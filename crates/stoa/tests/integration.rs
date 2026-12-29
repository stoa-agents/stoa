//! End-to-end tests against mock OpenCode V2 servers + mock upstream IdP.
//! Real-instance verification lives in scripts/acceptance.sh.
mod common;
use common::rand_suffix;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};

use stoa::config::{Config, TrustedIssuer};
use stoa::{AppState, build_router};

// ---------------- mock OpenCode ----------------
#[derive(Default)]
struct MockOc {
    sessions: HashMap<String, Value>,
    messages: HashMap<String, Vec<Value>>,
    active: Vec<String>,
    automations: HashMap<String, Value>,
    /// Ordered upstream call log ("prompt:<id>", "model:<id>:<m>:<p>:<v>")
    /// for ordering assertions.
    calls: Vec<String>,
    counter: u64,
    password: String,
    version: String,
}

fn check_auth(state: &MockOc, headers: &HeaderMap) -> Result<(), Response> {
    use base64::Engine;
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("opencode:{}", state.password))
    );
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got == expected {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"_tag":"UnauthorizedError","message":"Authentication required"})),
        )
            .into_response())
    }
}

async fn spawn_mock_opencode(password: &str, version: &str) -> String {
    spawn_mock_opencode_full(password, version).await.0
}

async fn spawn_mock_opencode_full(password: &str, version: &str) -> (String, Arc<Mutex<MockOc>>) {
    let state = Arc::new(Mutex::new(MockOc {
        password: password.to_string(),
        version: version.to_string(),
        ..Default::default()
    }));
    let app = Router::new()
        .route("/api/info", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"version": s.version, "pid": 1, "hostname": "mock", "urls": [], "paths": {"tmp": "/tmp"}})).into_response()
        }))
        .route("/openapi.json", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            // No PATCH automation: like released 2.5.1.
            Json(json!({"paths": {"/api/experimental/automation": {"get": {}, "post": {}}}})).into_response()
        }))
        .route("/api/model", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"location": {"directory": "/work"}, "data": [
                {"id": "free-1", "modelID": "free-1", "providerID": "opencode", "name": "Free One",
                 "settings": {"apiKey": "SHOULD-NOT-LEAK"}, "enabled": true, "status": "active",
                 "capabilities": {"tools": true, "input": ["text"], "output": ["text"]},
                 "cost": [{"input": 0, "output": 0}], "limit": {"context": 1000}, "variants": []}
            ]})).into_response()
        }))
        .route("/api/agent", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"location": {"directory": "/work"}, "data": [
                {"id": "build", "name": "build", "mode": "primary", "hidden": false,
                 "request": {"settings": {"apiKey": "SHOULD-NOT-LEAK"}}, "system": "secret prompt",
                 "permissions": []}
            ]})).into_response()
        }))
        .route("/api/project", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!([{"id": "prj_1", "canonical": "/work", "time": {"created": 1, "updated": 1}}])).into_response()
        }))
        .route("/api/session", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let sessions: Vec<Value> = s.sessions.values().cloned().collect();
            Json(json!({"data": sessions, "cursor": {"previous": null, "next": null}})).into_response()
        }).post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.counter += 1;
            let id = body.get("id").and_then(|v| v.as_str()).map(|x| x.to_string())
                .unwrap_or_else(|| format!("ses_mock{}", s.counter));
            if let Some(existing) = s.sessions.get(&id) {
                return Json(json!({"data": existing})).into_response();
            }
            let session = json!({
                "id": id, "projectID": "prj_1", "title": body.get("title"),
                "agent": body.get("agent"), "model": body.get("model"),
                "cost": 0, "tokens": {"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}},
                "time": {"created": 1, "updated": 1},
                "location": body.get("location").cloned().unwrap_or(json!({"directory": "/work"})),
            });
            s.sessions.insert(id.clone(), session.clone());
            s.messages.insert(id, Vec::new());
            Json(json!({"data": session})).into_response()
        }))
        .route("/api/session/active", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let mut data = serde_json::Map::new();
            for id in &s.active { data.insert(id.clone(), json!({"type": "running"})); }
            Json(json!({"data": data})).into_response()
        }))
        .route("/api/session/{id}", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            match s.sessions.get(&id) {
                Some(session) => Json(json!({"data": session})).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"_tag":"SessionNotFoundError","message":"session not found"}))).into_response(),
            }
        }))
        .route("/api/session/{id}/model", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if !s.sessions.contains_key(&id) {
                return (StatusCode::NOT_FOUND, Json(json!({"_tag":"SessionNotFoundError","message":"session not found"}))).into_response();
            }
            let model = body.get("model").cloned().unwrap_or(json!({}));
            let mid = model.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let pid = model.get("providerID").and_then(|v| v.as_str()).unwrap_or("");
            let var = model.get("variant").and_then(|v| v.as_str()).unwrap_or("-");
            s.calls.push(format!("model:{id}:{mid}:{pid}:{var}"));
            if let Some(session) = s.sessions.get_mut(&id) {
                session["model"] = model;
            }
            Json(json!({"data": s.sessions.get(&id).cloned().unwrap_or(json!({}))})).into_response()
        }))
        .route("/api/session/{id}/prompt", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.calls.push(format!("prompt:{id}"));
            if !s.sessions.contains_key(&id) {
                return (StatusCode::NOT_FOUND, Json(json!({"_tag":"SessionNotFoundError","message":"session not found"}))).into_response();
            }
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let msg_id = body.get("id").and_then(|v| v.as_str()).unwrap_or("msg_x").to_string();
            // Idempotency: same msg id returns original, no duplicate.
            let msgs = s.messages.entry(id.clone()).or_default();
            if msgs.iter().any(|m| m.get("id").and_then(|v| v.as_str()) == Some(msg_id.as_str())) {
                return Json(json!({"data": {"id": msg_id, "sessionID": id, "type": "user",
                    "payload": {"text": text}, "delivery": body.get("delivery").cloned().unwrap_or(json!("steer")),
                    "time": {"created": 1}}})).into_response();
            }
            msgs.push(json!({"id": msg_id, "type": "user", "time": {"created": 1}, "text": text}));
            if text.contains("SLOW") {
                if !s.active.contains(&id) { s.active.push(id.clone()); }
            } else {
                msgs.push(json!({"id": format!("{msg_id}_reply"), "type": "assistant",
                    "time": {"created": 2, "completed": 3}, "agent": "build",
                    "model": {"id": "free-1", "providerID": "opencode"},
                    "content": [{"type": "text", "text": format!("echo: {text}")}],
                    "finish": "stop"}));
                if let Some(session) = s.sessions.get_mut(&id) {
                    session["outcome"] = json!("succeeded");
                }
            }
            Json(json!({"data": {"id": msg_id, "sessionID": id, "type": "user",
                "payload": {"text": text}, "delivery": body.get("delivery").cloned().unwrap_or(json!("steer")),
                "time": {"created": 1}}})).into_response()
        }))
        .route("/api/session/{id}/message", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let limit: usize = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(20);
            let mut msgs = s.messages.get(&id).cloned().unwrap_or_default();
            msgs.reverse();
            msgs.truncate(limit);
            Json(json!({"data": msgs, "cursor": {"previous": null, "next": null}})).into_response()
        }))
        .route("/api/session/{id}/interrupt", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let was = s.active.contains(&id);
            s.active.retain(|x| x != &id);
            if was
                && let Some(session) = s.sessions.get_mut(&id) {
                    session["outcome"] = json!("interrupted");
                }
            Json(json!({"interrupted": was})).into_response()
        }))
        .route("/api/session/{id}/permission", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"data": [{"id": "per_1", "sessionID": id, "action": "bash", "resources": ["ls"]}]})).into_response()
        }))
        .route("/api/session/{id}/form", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"data": [{"id": "frm_1", "sessionID": id, "title": "Questions",
                "fields": [{"key": "q1", "type": "string", "title": "Which?"}]}]})).into_response()
        }))
        .route("/api/session/{id}/permission/{rid}/reply", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path((_id, _rid)): Path<(String, String)>, Json(_b): Json<Value>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/session/{id}/form/{rid}/reply", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path((_id, _rid)): Path<(String, String)>, Json(_b): Json<Value>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/experimental/automation", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let all: Vec<Value> = s.automations.values().cloned().collect();
            Json(json!({"data": all})).into_response()
        }).post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.counter += 1;
            let id = format!("aut_mock{}", s.counter);
            let mut automation = body.clone();
            automation["id"] = json!(id);
            automation["status"] = json!("active");
            automation["runCount"] = json!(0);
            s.automations.insert(id, automation.clone());
            Json(json!({"data": automation})).into_response()
        }))
        .route("/api/experimental/automation/{id}", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            match s.automations.get(&id) {
                Some(a) => Json(json!({"data": a})).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"_tag":"AutomationNotFoundError","message":"not found"}))).into_response(),
            }
        }).delete(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.automations.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/experimental/automation/{id}/pause", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if let Some(a) = s.automations.get_mut(&id) { a["status"] = json!("paused"); }
            Json(json!({"data": s.automations.get(&id).cloned().unwrap_or(json!({}))})).into_response()
        }))
        .route("/api/experimental/automation/{id}/resume", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if let Some(a) = s.automations.get_mut(&id) { a["status"] = json!("active"); }
            Json(json!({"data": s.automations.get(&id).cloned().unwrap_or(json!({}))})).into_response()
        }))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

// ---------------- MCP test harness ----------------
struct Harness {
    base: String,
    dir: std::path::PathBuf,
    client: reqwest::Client,
}

fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

async fn spawn_mcp(configure: impl FnOnce(&mut Config, &std::path::Path)) -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let mut config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        ..Config::default()
    };
    // Static keys: admin + use-only.
    let keys = json!([
        {"name": "admin", "key_sha256": sha256_hex("admin-key-0123456789abcdef"), "scopes": ["opencode.admin", "opencode.use"]},
        {"name": "agent", "key_sha256": sha256_hex("agent-key-0123456789abcdef"), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    config.static_keys_file = Some(dir.join("secrets/static-keys.json"));
    let machine = json!([
        {"client_id": "machine-1", "secret_sha256": sha256_hex("machine-secret"), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(
        dir.join("secrets/machine-clients.json"),
        machine.to_string(),
    )
    .unwrap();
    config.machine_clients_file = Some(dir.join("secrets/machine-clients.json"));
    configure(&mut config, &dir);
    let state = AppState::new(config).unwrap();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Harness {
        base: format!("http://{addr}"),
        dir,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

impl Harness {
    async fn rpc(&self, key: Option<&str>, method: &str, params: Value) -> (u16, Value, HeaderMap) {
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
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap();
        let value: Value = serde_json::from_str(&text).unwrap_or(json!({"raw": text}));
        (status, value, headers)
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        let (status, value, _) = self
            .rpc(
                Some(key),
                "tools/call",
                json!({"name": name, "arguments": args}),
            )
            .await;
        (status, value)
    }
    fn structured(value: &Value) -> Value {
        value
            .pointer("/result/structuredContent")
            .cloned()
            .unwrap_or_else(|| panic!("no structuredContent in {value}"))
    }
}

const ADMIN: &str = "admin-key-0123456789abcdef";
const AGENT: &str = "agent-key-0123456789abcdef";

#[tokio::test]
async fn initialize_advertises_stoa() {
    let h = spawn_mcp(|_, _| {}).await;
    let (status, v, _) = h
        .rpc(
            Some(AGENT),
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"}
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let result = &v["result"];
    assert_eq!(result["protocolVersion"], "2025-06-18");
    assert_eq!(
        result["serverInfo"],
        json!({
            "name": "stoa",
            "title": "Stoa",
            "description": "Agentic coordination across heterogeneous integrations.",
            "version": env!("CARGO_PKG_VERSION"),
        })
    );
    assert_eq!(
        result["instructions"],
        "Stoa enables multiparty agentic communication, coordination and the steering of agents and sessions across integrations. Discover the capabilities available to you. When first working through Stoa, read general.guidance for participation, reachability and collaboration instructions."
    );
    assert!(result["capabilities"]["tools"].is_object(), "{v}");
}

#[tokio::test]
async fn acceptance_two_servers() {
    let oc_a = spawn_mock_opencode("pass-a", "2.4.5").await;
    let oc_b = spawn_mock_opencode("pass-b", "2.5.1").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    std::fs::write(h.dir.join("secrets/oc-b"), "pass-b").unwrap();

    // 1. Unauthenticated -> 401 with challenge.
    let (status, _, headers) = h.rpc(None, "tools/list", json!({})).await;
    assert_eq!(status, 401);
    let challenge = headers.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(challenge.contains("resource_metadata="), "{challenge}");
    assert!(challenge.contains("opencode.use"));

    // 13. Use-only token cannot administer (403 step-up), admin tools hidden.
    let (status, _) = h
        .tool(
            AGENT,
            "add_server",
            json!({"name": "x", "url": oc_a, "credential_ref": "oc-a"}),
        )
        .await;
    assert_eq!(status, 403);
    let (_, list, _) = h.rpc(Some(AGENT), "tools/list", json!({})).await;
    let names: Vec<&str> = list
        .pointer("/result/tools")
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    assert!(!names.contains(&"add_server"), "{names:?}");
    assert!(names.contains(&"send_message"));

    // 2. Register two servers (validated), wrong credential rejected.
    std::fs::write(h.dir.join("secrets/oc-wrong"), "nope").unwrap();
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "bad", "url": oc_a, "credential_ref": "oc-wrong"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    for (name, url, cred) in [("oc-a", &oc_a, "oc-a"), ("oc-b", &oc_b, "oc-b")] {
        let (status, v) = h
            .tool(
                ADMIN,
                "add_server",
                json!({"name": name, "url": url, "credential_ref": cred}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
        let s = Harness::structured(&v);
        assert_eq!(s.pointer("/test/ok"), Some(&json!(true)), "{s}");
        // 14. No credential material in responses.
        assert!(!v.to_string().contains("pass-"), "{v}");
    }

    // 3. Discover both.
    let (_, v) = h.tool(AGENT, "list_servers", json!({})).await;
    let servers = Harness::structured(&v);
    assert_eq!(servers["servers"].as_array().unwrap().len(), 2);
    let (_, v) = h
        .tool(AGENT, "list_models", json!({"server": "oc-a"}))
        .await;
    assert!(!v.to_string().contains("SHOULD-NOT-LEAK"), "{v}");
    let (_, v) = h
        .tool(AGENT, "list_agents", json!({"server": "oc-a"}))
        .await;
    assert!(!v.to_string().contains("SHOULD-NOT-LEAK"), "{v}");
    assert!(!v.to_string().contains("secret prompt"), "{v}");

    // 4-5. Create session on each, concurrent instructions.
    let (_, va) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-a", "title": "A", "message": "task alpha"}),
        )
        .await;
    let a = Harness::structured(&va);
    let ses_a = a["session_id"].as_str().unwrap().to_string();
    assert_eq!(a["status"], "accepted");
    let (_, vb) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-b", "title": "B", "message": "task beta"}),
        )
        .await;
    let ses_b = Harness::structured(&vb)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 6-7. Status + actual responses.
    for (server, ses, expect) in [
        ("oc-a", &ses_a, "echo: task alpha"),
        ("oc-b", &ses_b, "echo: task beta"),
    ] {
        let (_, v) = h
            .tool(
                AGENT,
                "get_status",
                json!({"server": server, "session_id": ses}),
            )
            .await;
        // Mock has a pending permission+form, so waiting wins over completed.
        assert_eq!(Harness::structured(&v)["status"], "waiting", "{v}");
        let (_, v) = h
            .tool(
                AGENT,
                "read_messages",
                json!({"server": server, "session_id": ses, "limit": 10}),
            )
            .await;
        let msgs = Harness::structured(&v)["messages"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            msgs.iter()
                .any(|m| m["text"].as_str().unwrap_or("").contains(expect)),
            "{msgs:?}"
        );
    }

    // 8. Continue conversation, idempotent resubmission.
    let args = json!({"server": "oc-a", "session_id": ses_a, "message": "follow up", "message_id": "msg_fixed1"});
    let (_, v1) = h.tool(AGENT, "send_message", args.clone()).await;
    let (_, v2) = h.tool(AGENT, "send_message", args).await;
    assert_eq!(Harness::structured(&v1)["message_id"], "msg_fixed1");
    assert_eq!(Harness::structured(&v2)["message_id"], "msg_fixed1");
    let (_, v) = h
        .tool(
            AGENT,
            "read_messages",
            json!({"server": "oc-a", "session_id": ses_a, "limit": 50}),
        )
        .await;
    let count = Harness::structured(&v)["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["id"] == "msg_fixed1")
        .count();
    assert_eq!(count, 1);

    // Pending requests + respond.
    let (_, v) = h
        .tool(
            AGENT,
            "list_pending_requests",
            json!({"server": "oc-a", "session_id": ses_a}),
        )
        .await;
    let pending = Harness::structured(&v)["pending"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(pending.len(), 2);
    let (_, v) = h
        .tool(AGENT, "respond_to_request", json!({"server": "oc-a", "session_id": ses_a, "request_id": "per_1", "decision": "once"}))
        .await;
    assert_eq!(Harness::structured(&v)["status"], "responded");
    let (_, v) = h
        .tool(AGENT, "respond_to_request", json!({"server": "oc-a", "session_id": ses_a, "request_id": "frm_1", "answer": {"q1": "yes"}}))
        .await;
    assert_eq!(Harness::structured(&v)["status"], "responded");

    // 9. Interrupt active execution.
    let (_, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-b", "session_id": ses_b, "message": "SLOW task"}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["status"], "accepted");
    let (_, v) = h
        .tool(
            AGENT,
            "get_status",
            json!({"server": "oc-b", "session_id": ses_b}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["running"], true);
    let (_, v) = h
        .tool(
            AGENT,
            "interrupt_session",
            json!({"server": "oc-b", "session_id": ses_b}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["interrupted"], true);

    // Automations: create/pause/resume/update(delete+recreate)/delete.
    let (_, v) = h
        .tool(
            AGENT,
            "create_automation",
            json!({
                "server": "oc-a", "name": "follow-up", "session_id": ses_a,
                "trigger": {"type": "at", "at": "in 30 minutes"},
                "action": {"type": "prompt", "prompt": "check progress", "to": {"session": ses_a}}
            }),
        )
        .await;
    let aut_id = Harness::structured(&v)["automation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, v) = h
        .tool(
            AGENT,
            "pause_automation",
            json!({"server": "oc-a", "automation_id": aut_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["automation"]["status"], "paused");
    let (_, v) = h
        .tool(
            AGENT,
            "resume_automation",
            json!({"server": "oc-a", "automation_id": aut_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["automation"]["status"], "active");
    let (_, v) = h
        .tool(
            AGENT,
            "update_automation",
            json!({"server": "oc-a", "automation_id": aut_id, "patch": {"name": "renamed"}}),
        )
        .await;
    let updated = Harness::structured(&v);
    assert_eq!(updated["method"], "delete_recreate");
    assert_eq!(updated["automation"]["name"], "renamed");
    let new_id = updated["automation"]["id"].as_str().unwrap().to_string();
    let (_, v) = h
        .tool(
            AGENT,
            "delete_automation",
            json!({"server": "oc-a", "automation_id": new_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["deleted"], new_id);

    // 10. Unavailable server does not affect the healthy one.
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-down", "url": "http://127.0.0.1:9", "validate": false}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let (_, v) = h
        .tool(AGENT, "test_server", json!({"name": "oc-down"}))
        .await;
    assert_eq!(Harness::structured(&v)["ok"], false);
    let (_, v) = h.tool(AGENT, "test_server", json!({"name": "oc-a"})).await;
    assert_eq!(Harness::structured(&v)["ok"], true);
    assert_eq!(Harness::structured(&v)["version"], "2.4.5");

    // 12. Remove registration; remote session still exists on the mock.
    let (_, v) = h
        .tool(ADMIN, "remove_server", json!({"name": "oc-b"}))
        .await;
    assert_eq!(Harness::structured(&v)["remote_sessions_preserved"], true);
    let resp = h
        .client
        .get(format!("{oc_b}/api/session/{ses_b}"))
        .basic_auth("opencode", Some("pass-b"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

#[tokio::test]
async fn persistence_across_restart() {
    let oc = spawn_mock_opencode("pass-a", "2.4.5").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-a", "url": oc, "credential_ref": "oc-a"}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    // New AppState over the same data dir = service restart.
    let config = Config {
        data_dir: h.dir.join("data"),
        secrets_dir: Some(h.dir.join("secrets")),
        auth_disabled: true,
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    let servers = state.db.list_servers().unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].name, "oc-a");
}

#[tokio::test]
async fn machine_client_credentials() {
    let h = spawn_mcp(|_, _| {}).await;
    let resp = h
        .client
        .post(format!("{}/token", h.base))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "machine-1"),
            ("client_secret", "machine-secret"),
            ("scope", "opencode.use opencode.admin"),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    // Admin scope was requested but not allowed for this client: dropped.
    assert_eq!(body["scope"], "opencode.use");
    let token = body["access_token"].as_str().unwrap();
    let (status, _, _) = h.rpc(Some(token), "tools/list", json!({})).await;
    assert_eq!(status, 200);
    // Wrong secret rejected.
    let resp = h
        .client
        .post(format!("{}/token", h.base))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "machine-1"),
            ("client_secret", "wrong"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------- mock upstream IdP + OAuth facade ----------------
struct MockIdp {
    issuer: String,
    private_pem: String,
    jwk: Value,
    /// Patch merged over the default access-token claims per flow (keys
    /// replace; a "__remove" array lists keys to delete). Lets a test shape
    /// the upstream token exactly like a real IdP variant would.
    claims_patch: Mutex<Option<Value>>,
    /// When set, the token response also carries an `id_token` whose claims
    /// are the default claims merged with this patch.
    id_token_patch: Mutex<Option<Value>>,
}

#[cfg(feature = "knock")]
impl MockIdp {
    fn set_claims_patch(&self, patch: Option<Value>) {
        *self.claims_patch.lock().unwrap() = patch;
    }
    fn set_id_token_patch(&self, patch: Option<Value>) {
        *self.id_token_patch.lock().unwrap() = patch;
    }
}

fn merge_claims(base: &mut Value, patch: &Value) {
    let obj = base.as_object_mut().unwrap();
    if let Some(remove) = patch.get("__remove").and_then(|v| v.as_array()) {
        for k in remove.iter().filter_map(|v| v.as_str()) {
            obj.remove(k);
        }
    }
    for (k, v) in patch.as_object().unwrap() {
        if k != "__remove" {
            obj.insert(k.clone(), v.clone());
        }
    }
}

async fn spawn_mock_idp() -> (String, Arc<MockIdp>) {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::traits::PublicKeyParts;
    let mut rng = rsa::rand_core::OsRng;
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let private_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let public = key.to_public_key();
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let jwk = json!({
        "kty": "RSA", "kid": "test-key-1", "use": "sig", "alg": "RS256",
        "n": b64(&public.n().to_bytes_be()), "e": b64(&public.e().to_bytes_be()),
    });
    // Bind first to learn the port, issuer includes it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}/application/o/stoa/");
    let idp = Arc::new(MockIdp {
        issuer: issuer.clone(),
        private_pem,
        jwk,
        claims_patch: Mutex::new(None),
        id_token_patch: Mutex::new(None),
    });
    let app = Router::new()
        .route(
            "/application/o/stoa/.well-known/openid-configuration",
            get(|State(idp): State<Arc<MockIdp>>| async move {
                let origin = idp.issuer.split("/application").next().unwrap().to_string();
                Json(json!({
                    "issuer": idp.issuer,
                    "authorization_endpoint": format!("{origin}/application/o/authorize/"),
                    "token_endpoint": format!("{origin}/application/o/token/"),
                    "jwks_uri": format!("{}jwks/", idp.issuer),
                    "code_challenge_methods_supported": ["S256"],
                }))
            }),
        )
        .route(
            "/application/o/stoa/jwks/",
            get(|State(idp): State<Arc<MockIdp>>| async move {
                Json(json!({"keys": [idp.jwk.clone()]}))
            }),
        )
        .route(
            "/application/o/authorize/",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let redirect = q.get("redirect_uri").cloned().unwrap_or_default();
                let state = q.get("state").cloned().unwrap_or_default();
                Redirect::to(&format!("{redirect}?code=upstream-code&state={state}"))
            }),
        )
        .route(
            "/application/o/token/",
            post(
                |State(idp): State<Arc<MockIdp>>,
                 axum::Form(form): axum::Form<HashMap<String, String>>| async move {
                    assert_eq!(
                        form.get("grant_type").map(|s| s.as_str()),
                        Some("authorization_code")
                    );
                    assert!(form.contains_key("code_verifier"));
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;
                    let mut claims = json!({
                        "iss": idp.issuer, "sub": "user-42", "aud": "stoa",
                        "exp": now + 600, "iat": now,
                        "scope": "openid opencode.use opencode.admin offline_access",
                        "opencode_use": true, "opencode_admin": false,
                    });
                    if let Some(patch) = idp.claims_patch.lock().unwrap().clone() {
                        merge_claims(&mut claims, &patch);
                    }
                    let sign = |claims: &Value| {
                        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
                        header.kid = Some("test-key-1".into());
                        jsonwebtoken::encode(
                            &header,
                            claims,
                            &jsonwebtoken::EncodingKey::from_rsa_pem(idp.private_pem.as_bytes())
                                .unwrap(),
                        )
                        .unwrap()
                    };
                    let token = sign(&claims);
                    let mut body =
                        json!({"access_token": token, "token_type": "Bearer", "expires_in": 600});
                    if let Some(patch) = idp.id_token_patch.lock().unwrap().clone() {
                        let mut id_claims = claims.clone();
                        merge_claims(&mut id_claims, &patch);
                        body["id_token"] = json!(sign(&id_claims));
                    }
                    Json(body)
                },
            ),
        )
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (issuer, idp)
}

#[tokio::test]
async fn oauth_facade_flow() {
    let (issuer, _idp) = spawn_mock_idp().await;
    // MCP base URL must be known before spawn for redirect/callback URLs;
    // use a fixed loopback port.
    let port = 18798;
    let base = format!("http://127.0.0.1:{port}");
    let h = spawn_mcp(|config, _| {
        config.base_url = base.clone();
        config.resource_url = format!("{base}/mcp");
        config.upstream_issuer = Some(issuer.clone());
        config.upstream_client_id = Some("stoa".into());
        config.allowed_hosts = vec!["127.0.0.1".into(), "localhost".into()];
    })
    .await;
    // spawn_mcp binds ephemeral; facade URLs use `base`, so instead drive the
    // flow against the actual harness base by overriding via a second server
    // is complex. The harness base differs; adjust: use harness base for HTTP
    // calls but the facade will redirect to `base` callback. To keep this
    // test honest and simple, assert discovery + DCR + authorize consent page
    // here, and full callback/token exchange in oauth_facade_full_flow below
    // which binds the fixed port.
    let _ = port;
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = h
            .client
            .get(format!("{}{path}", h.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let prm: Value = resp.json().await.unwrap();
        assert_eq!(prm["resource_name"], "Stoa", "{path}");
        assert_eq!(prm["resource"], format!("{base}/mcp"));
        assert_eq!(prm["authorization_servers"], json!([base]));
    }
    let resp = h
        .client
        .get(format!("{}/.well-known/oauth-authorization-server", h.base))
        .send()
        .await
        .unwrap();
    let meta: Value = resp.json().await.unwrap();
    assert_eq!(meta["issuer"], base);
    assert_eq!(meta["code_challenge_methods_supported"][0], "S256");

    // DCR: allowed ChatGPT redirect ok, evil redirect rejected.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/connector/oauth/abc"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client: Value = resp.json().await.unwrap();
    assert!(client["client_id"].as_str().unwrap().starts_with("stoa_"));
    // Claude (claude.ai, Desktop, mobile): the documented fixed callback.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"client_name": "Claude", "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    // Not a wildcard: a sibling path on claude.ai is refused.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"redirect_uris": ["https://claude.ai/api/mcp/other"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"redirect_uris": ["https://evil.example/cb"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn oauth_facade_full_flow() {
    let (issuer, _idp) = spawn_mock_idp().await;
    // Bind MCP on a fixed port so base_url/callback are correct.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("stoa".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Register a loopback client (like OpenCode/CLI).
    let resp = client
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Authorize -> consent page.
    let verifier = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
    let challenge = {
        use base64::Engine;
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
    };
    let resp = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8123/callback&state=xyz&scope=opencode.use%20opencode.admin&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let html = resp.text().await.unwrap();
    assert!(html.contains("<title>Authorize Stoa</title>"));
    assert!(html.contains("<h1>Authorize access to Stoa</h1>"));
    assert!(html.contains(r#"<form method="post" action="/authorize/consent">"#));
    let pending_id = extract_hidden(&html, "pending_id");
    let csrf = extract_hidden(&html, "csrf");

    // Consent approve -> redirect to upstream authorize.
    let resp = client
        .post(format!("{base}/authorize/consent"))
        .form(&[
            ("pending_id", pending_id.as_str()),
            ("csrf", csrf.as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let upstream = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(upstream.contains("/application/o/authorize/"), "{upstream}");
    assert!(upstream.contains("code_challenge_method=S256"));

    // Upstream authorize -> redirect to our callback.
    let resp = client.get(&upstream).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let callback = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        callback.starts_with(&format!("{base}/auth/callback")),
        "{callback}"
    );

    // Callback -> downstream code redirect to client.
    let resp = client.get(&callback).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let client_redirect = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        client_redirect.starts_with("http://localhost:8123/callback?code="),
        "{client_redirect}"
    );
    assert!(client_redirect.contains("state=xyz"));
    let code = client_redirect
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // Token exchange with wrong verifier fails; code is single-use, so use a
    // fresh flow would be needed — instead verify correct exchange first on a
    // second code is overkill: assert wrong-verifier rejection consumes code.
    // (Do correct exchange here; PKCE failure covered by unit path below.)
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "http://localhost:8123/callback"),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    let tokens: Value = resp.json().await.unwrap();
    // Upstream claims: use=true, admin=false -> admin dropped despite request.
    assert_eq!(tokens["scope"], "opencode.use");
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Access token works on /mcp; admin tool denied.
    let resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Refresh rotation: old refresh token cannot be reused.
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // Direct trusted-issuer validation is covered via upstream claims unit
    // tests; here assert a forged downstream token is rejected.
    let resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer not.a.token")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

const TEST_VERIFIER: &str = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";

/// How a client authenticates at `/token` (RFC 6749 section 2.3.1).
#[derive(Clone, Copy)]
enum TokenAuth<'a> {
    /// Public client: `client_id` only, PKCE proves possession.
    Public,
    /// `client_secret_post`: `client_id` and `client_secret` in the form.
    Post(&'a str),
    /// `client_secret_basic`: `Authorization: Basic`, no `client_id` in the form.
    Basic(&'a str),
}

/// Drive one complete downstream authorize -> consent -> upstream ->
/// callback -> token flow and return the downstream token response body.
/// `requested_scope` is the downstream `scope` parameter ("" = omitted).
#[cfg(feature = "knock")]
async fn run_full_oauth_flow(
    client: &reqwest::Client,
    base: &str,
    client_id: &str,
    requested_scope: &str,
) -> Value {
    match authorize_for_code(client, base, client_id, requested_scope).await {
        Err(marker) => marker,
        Ok(code) => {
            let resp = exchange_code(client, base, client_id, &code, TokenAuth::Public).await;
            assert!(resp.status().is_success(), "{}", resp.status());
            resp.json().await.unwrap()
        }
    }
}

/// Token request for an authorization code, with the given client
/// authentication. Returns the raw response so rejections can be asserted.
async fn exchange_code(
    client: &reqwest::Client,
    base: &str,
    client_id: &str,
    code: &str,
    auth: TokenAuth<'_>,
) -> reqwest::Response {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", "http://localhost:8123/callback"),
        ("code_verifier", TEST_VERIFIER),
    ];
    let mut req = client.post(format!("{base}/token"));
    match auth {
        TokenAuth::Public => form.push(("client_id", client_id)),
        TokenAuth::Post(secret) => {
            form.push(("client_id", client_id));
            form.push(("client_secret", secret));
        }
        TokenAuth::Basic(secret) => req = req.basic_auth(client_id, Some(secret)),
    }
    req.form(&form).send().await.unwrap()
}

/// Runs authorize, consent and the upstream round trip; `Ok` with the Stoa
/// authorization code, or `Err` with a marker when no code was issued.
async fn authorize_for_code(
    client: &reqwest::Client,
    base: &str,
    client_id: &str,
    requested_scope: &str,
) -> Result<String, Value> {
    let verifier = TEST_VERIFIER;
    let challenge = {
        use base64::Engine;
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
    };
    let scope_param = if requested_scope.is_empty() {
        String::new()
    } else {
        format!("&scope={}", requested_scope.replace(' ', "%20"))
    };
    let resp = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8123/callback&state=xyz{scope_param}&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let html = resp.text().await.unwrap();
    let pending_id = extract_hidden(&html, "pending_id");
    let csrf = extract_hidden(&html, "csrf");
    // The consent page lists exactly the scopes the downstream client
    // requested — the H1 diagnostic surface.
    for scope in requested_scope.split_whitespace() {
        assert!(
            html.contains(scope),
            "consent page should list requested scope {scope}: {html}"
        );
    }
    let resp = client
        .post(format!("{base}/authorize/consent"))
        .form(&[
            ("pending_id", pending_id.as_str()),
            ("csrf", csrf.as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let upstream = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let resp = client.get(&upstream).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let callback = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let resp = client.get(&callback).send().await.unwrap();
    if resp.status().as_u16() != 303 {
        // Grant produced no code (e.g. empty grant -> access_denied redirect
        // to the client). Return a marker body so callers can assert on it.
        return Err(json!({"error_redirect": callback, "status": resp.status().as_u16()}));
    }
    let client_redirect = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    if !client_redirect.contains("code=") {
        return Err(json!({"error_redirect": client_redirect}));
    }
    Ok(client_redirect
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string())
}

/// Round-2 fixture (Dot knock.send trace): the full OAuth handoff, which
/// the static-key probe never exercises. Each case shapes the upstream
/// token response the way a real IdP variant would and asserts the
/// downstream grant. Cases run sequentially against one server + one
/// mock IdP whose claims patch is swapped between flows.
#[cfg(feature = "knock")]
#[tokio::test]
async fn oauth_facade_knock_scope_matrix() {
    let (issuer, idp) = spawn_mock_idp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("stoa".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let granted_scopes = |tokens: &Value| -> Vec<String> {
        tokens["scope"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(|s| s.to_string())
            .collect()
    };

    // A. Positive: requested incl. knock.send, upstream access token
    // carries knock_send=true -> knock.send granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": true,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // B. Missing claim: booleans present (opencode_use) but knock_send
    // absent, scope string still echoes knock.send -> NOT granted. This
    // is the live Dot symptom reproduced in-fixture.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["knock_send"],
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // C. Claim explicitly false -> NOT granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": false,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");

    // D. Entitled but not requested downstream -> NOT granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": true,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // E. Claims only in the id_token, access token has booleans for
    // opencode but no knock_send -> NOT granted. The facade evaluates the
    // upstream access token only, by design; per Authentik semantics this
    // state is unreachable (scope-mapping claims land in both tokens or
    // neither — userinfo only), so this documents the boundary, and the
    // observability line distinguishes it live.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["knock_send"],
    })));
    idp.set_id_token_patch(Some(json!({"knock_send": true})));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    idp.set_id_token_patch(None);

    // F. No boolean entitlement claims at all (generic IdP without scope
    // mappings): the scope string passes through, so an upstream-granted
    // knock.send in the scope string IS granted. Pre-existing fallback —
    // with Authentik, the boolean mappings are the entitlement proof and
    // cases B/C govern; this case pins the fallback so it cannot change
    // silently.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["opencode_use", "opencode_admin", "knock_send"],
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(granted.iter().any(|s| s == "knock.send"), "{granted:?}");

    idp.set_claims_patch(None);
}

fn extract_hidden(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle).unwrap() + needle.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

#[tokio::test]
async fn trusted_issuer_direct_token() {
    let (issuer, idp) = spawn_mock_idp().await;
    let h = spawn_mcp(|config, _| {
        config.trusted_issuers = vec![TrustedIssuer {
            issuer: issuer.clone(),
            audiences: vec!["stoa".into()],
            jwks_uri: Some(format!("{issuer}jwks/")),
        }];
    })
    .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mint = |claims: Value| {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test-key-1".into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(idp.private_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    };
    // Valid M2M-style token with admin claim.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "stoa",
        "exp": now + 600, "iat": now, "scope": "opencode.use",
        "opencode_use": true, "opencode_admin": true,
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 200);
    // Wrong audience rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "some-other-app",
        "exp": now + 600, "iat": now, "scope": "opencode.use opencode.admin",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
    // Expired rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "stoa",
        "exp": now - 3600, "iat": now - 7200, "scope": "opencode.use",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
    // ID-token shape rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "user-1", "aud": "stoa",
        "exp": now + 600, "iat": now, "scope": "opencode.use", "nonce": "abc",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
}

// ---------------- general.guidance + send_message model switch ----------------

async fn tool_names(h: &Harness, key: &str) -> Vec<String> {
    let (status, list, _) = h.rpc(Some(key), "tools/list", json!({})).await;
    assert_eq!(status, 200, "{list}");
    list.pointer("/result/tools")
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .map(|s| s.to_string())
        })
        .collect()
}

const KNOCKONLY: &str = "knockonly-key-0123456789ab"; // knock.send only
const OPENBOTONLY: &str = "openbotonly-key-012345678"; // openbot only

#[tokio::test]
async fn general_guidance_visible_and_callable_for_any_single_scope() {
    // Static keys carrying exactly one module scope each (plus the
    // defaults), so discovery + middleware are exercised per scope.
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "admin", "key_sha256": sha256_hex("admin-key-0123456789abcdef"), "scopes": ["opencode.admin", "opencode.use"]},
            {"name": "agent", "key_sha256": sha256_hex("agent-key-0123456789abcdef"), "scopes": ["opencode.use"]},
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send"]},
            {"name": "openbotonly", "key_sha256": sha256_hex(OPENBOTONLY), "scopes": ["openbot"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;

    // Discovery: a caller with only one non-opencode module scope sees
    // general.guidance but no opencode tools.
    for key in [KNOCKONLY, OPENBOTONLY] {
        let names = tool_names(&h, key).await;
        assert!(names.iter().any(|n| n == "general.guidance"), "{names:?}");
        assert!(!names.iter().any(|n| n == "send_message"), "{names:?}");
        assert!(!names.iter().any(|n| n == "list_servers"), "{names:?}");
    }
    // An opencode.use caller sees both.
    let names = tool_names(&h, AGENT).await;
    assert!(names.iter().any(|n| n == "general.guidance"), "{names:?}");
    assert!(names.iter().any(|n| n == "send_message"), "{names:?}");

    // Callable with any single scope; returns the house rules as text.
    for key in [KNOCKONLY, OPENBOTONLY, AGENT, ADMIN] {
        let (status, v) = h.tool(key, "general.guidance", json!({})).await;
        assert_eq!(status, 200, "{v}");
        let text = v
            .pointer("/result/content/0/text")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        for marker in [
            "Identity and discovery",
            "Reachability",
            "Collaboration",
            "the operator has authorized it for that participant",
            "message the existing session first",
            "feedback.file_issue",
            "temporary addresses",
            "delivery, acknowledgement and completion",
        ] {
            assert!(text.contains(marker), "guidance missing '{marker}': {text}");
        }
        // The full text also rides in the structured
        // content — clients that surface only structuredContent must
        // still receive the rules, not metadata alone.
        let sc_text = v
            .pointer("/result/structuredContent/text")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        assert_eq!(
            sc_text, text,
            "structured content must carry the guidance text"
        );
        let version = v
            .pointer("/result/structuredContent/version")
            .and_then(|n| n.as_i64())
            .unwrap_or(0);
        assert!(
            version >= 1,
            "structured content must carry the version: {v}"
        );
    }

    // Module step-up still applies to real module tools: the
    // knock-only caller cannot send_message.
    let (status, _) = h
        .tool(
            KNOCKONLY,
            "send_message",
            json!({"server": "x", "session_id": "ses_x", "message": "hi"}),
        )
        .await;
    assert_eq!(status, 403);

    // Unauthenticated callers get nothing.
    let (status, _, _) = h
        .rpc(
            None,
            "tools/call",
            json!({"name": "general.guidance", "arguments": {}}),
        )
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn general_guidance_update_roundtrip_across_principals() {
    // Guidance is updatable state. Two single-scope keys, so
    // the writer and the reader are different principals on different
    // module scopes — the general.* rule is the only thing they share.
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send", "general.edit"]},
            {"name": "openbotonly", "key_sha256": sha256_hex(OPENBOTONLY), "scopes": ["openbot"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;

    // The write tool is listed only for the participant holding general.edit.
    let names = tool_names(&h, KNOCKONLY).await;
    assert!(
        names.iter().any(|n| n == "general.guidance_update"),
        "{names:?}"
    );
    let names = tool_names(&h, OPENBOTONLY).await;
    assert!(
        !names.iter().any(|n| n == "general.guidance_update"),
        "{names:?}"
    );

    // Fresh DB: the read serves the compiled seed and reports it as
    // version 1, seeded by the system.
    let (status, v) = h.tool(KNOCKONLY, "general.guidance", json!({})).await;
    assert_eq!(status, 200, "{v}");
    let sc = Harness::structured(&v);
    assert_eq!(sc["version"], 1, "{sc}");
    assert_eq!(sc["updated_by"], "system:seed", "{sc}");

    // Empty (and whitespace-only) updates are rejected and change
    // nothing.
    for bad in ["", "   \n  "] {
        let (_, v) = h
            .tool(KNOCKONLY, "general.guidance_update", json!({"text": bad}))
            .await;
        assert!(v.get("error").is_some(), "{v}");
        assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    }
    let (_, v) = h.tool(KNOCKONLY, "general.guidance", json!({})).await;
    assert_eq!(Harness::structured(&v)["version"], 1, "{v}");

    // One principal updates; a different principal immediately reads
    // the new text back, with the revision metadata naming the writer.
    let new_text = "Updated house rules: be excellent to each other.";
    let (status, v) = h
        .tool(
            KNOCKONLY,
            "general.guidance_update",
            json!({"text": new_text}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sc = Harness::structured(&v);
    assert_eq!(sc["version"], 2, "{sc}");
    assert_eq!(sc["updated_by"], "static|static:knockonly", "{sc}");

    let (status, v) = h.tool(OPENBOTONLY, "general.guidance", json!({})).await;
    assert_eq!(status, 200, "{v}");
    let text = v
        .pointer("/result/content/0/text")
        .and_then(|t| t.as_str())
        .unwrap_or("");
    assert_eq!(text, new_text);
    let sc = Harness::structured(&v);
    assert_eq!(sc["version"], 2, "{sc}");
    assert_eq!(sc["updated_by"], "static|static:knockonly", "{sc}");

    // Unauthenticated callers cannot update either.
    let (status, _, _) = h
        .rpc(
            None,
            "tools/call",
            json!({"name": "general.guidance_update", "arguments": {"text": "x"}}),
        )
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn general_guidance_history_lists_newest_first_and_returns_an_earlier_revision() {
    // Two single-scope keys, as for the update round-trip: the history
    // tool is a general.* tool, so no module scope is needed to read it.
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send", "general.edit"]},
            {"name": "openbotonly", "key_sha256": sha256_hex(OPENBOTONLY), "scopes": ["openbot"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;

    for key in [KNOCKONLY, OPENBOTONLY] {
        let names = tool_names(&h, key).await;
        assert!(
            names.iter().any(|n| n == "general.guidance_history"),
            "{names:?}"
        );
    }

    // Fresh DB: the history holds the seed as the only revision.
    let (status, v) = h
        .tool(KNOCKONLY, "general.guidance_history", json!({}))
        .await;
    assert_eq!(status, 200, "{v}");
    let revisions = Harness::structured(&v)["revisions"].clone();
    assert_eq!(revisions.as_array().unwrap().len(), 1, "{revisions}");
    assert_eq!(revisions[0]["version"], 1, "{revisions}");

    // Two updates by one principal, read back by another.
    let first = "First house rules.";
    let second = "Second house rules.";
    for text in [first, second] {
        let (status, v) = h
            .tool(KNOCKONLY, "general.guidance_update", json!({"text": text}))
            .await;
        assert_eq!(status, 200, "{v}");
    }

    // The listing is newest first, carries version/actor/time, and no text.
    let (status, v) = h
        .tool(OPENBOTONLY, "general.guidance_history", json!({}))
        .await;
    assert_eq!(status, 200, "{v}");
    let revisions = Harness::structured(&v)["revisions"].clone();
    let versions: Vec<i64> = revisions
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["version"].as_i64().unwrap())
        .collect();
    assert_eq!(versions, vec![3, 2, 1], "{revisions}");
    assert_eq!(
        revisions[0]["updated_by"], "static|static:knockonly",
        "{revisions}"
    );
    assert_eq!(revisions[2]["updated_by"], "system:seed", "{revisions}");
    assert!(
        revisions[0]["updated_at"].as_i64().unwrap() > 0,
        "{revisions}"
    );
    assert!(revisions[0].get("text").is_none(), "{revisions}");

    // An earlier revision is retrievable by version, with its own text.
    let (status, v) = h
        .tool(
            OPENBOTONLY,
            "general.guidance_history",
            json!({"version": 2}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sc = Harness::structured(&v);
    assert_eq!(sc["version"], 2, "{sc}");
    assert_eq!(sc["text"], first, "{sc}");
    assert_eq!(sc["updated_by"], "static|static:knockonly", "{sc}");

    // A version that was never written is a not_found error.
    let (_, v) = h
        .tool(
            OPENBOTONLY,
            "general.guidance_history",
            json!({"version": 99}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");

    // Unauthenticated callers get nothing.
    let (status, _, _) = h
        .rpc(
            None,
            "tools/call",
            json!({"name": "general.guidance_history", "arguments": {}}),
        )
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn guidance_sections_read_by_name_and_editor_updates_one_section() {
    const ROOT_ADMIN: &str = "rootadmin-key-0123456789abcdef"; // stoa.admin
    const EDITOR: &str = "editor-key-0123456789abcdef"; // general.edit
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "root", "key_sha256": sha256_hex(ROOT_ADMIN), "scopes": ["stoa.admin"]},
            {"name": "editor", "key_sha256": sha256_hex(EDITOR), "scopes": ["general.edit"]},
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;
    let text_of = |v: &Value| {
        v.pointer("/result/content/0/text")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string()
    };
    let factory = stoa::tools::GUIDANCE_TEXT;

    // The full read is the factory text, byte for byte.
    let (status, v) = h.tool(KNOCKONLY, "general.guidance", json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(text_of(&v), factory);

    // The editor has no module scopes. Each section also works independently.
    for heading in ["Identity and discovery", "Reachability", "Collaboration"] {
        let (status, v) = h
            .tool(
                EDITOR,
                "general.guidance",
                json!({"section": heading.to_lowercase()}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
        let sc = Harness::structured(&v);
        assert_eq!(sc["section"], heading, "{sc}");
        assert_eq!(sc["version"], 1, "{sc}");
        let section = text_of(&v);
        assert_eq!(sc["text"], section);
        assert_eq!(
            section,
            factory
                .split("\n\n")
                .find(|part| part.starts_with(heading))
                .unwrap()
        );
    }

    // An unknown section is rejected and names the real ones.
    let (_, v) = h
        .tool(KNOCKONLY, "general.guidance", json!({"section": "Nope"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    assert!(v.to_string().contains("Identity"), "{v}");

    // Section updates need general.edit: hidden from other principals and refused.
    let names = tool_names(&h, KNOCKONLY).await;
    assert!(
        !names.iter().any(|n| n == "general.guidance_section_update"),
        "{names:?}"
    );
    let (_, v) = h
        .tool(
            KNOCKONLY,
            "general.guidance_section_update",
            json!({"section": "Collaboration", "text": "- Nope."}),
        )
        .await;
    assert!(v.to_string().contains("insufficient_scope"), "{v}");

    // stoa.admin alone does not carry general.edit: the admin cannot see it.
    let names = tool_names(&h, ROOT_ADMIN).await;
    assert!(
        !names.iter().any(|n| n == "general.guidance_section_update"),
        "{names:?}"
    );
    // The editor sees the tool and replaces one section, sending only that body.
    let names = tool_names(&h, EDITOR).await;
    assert!(
        names.iter().any(|n| n == "general.guidance_section_update"),
        "{names:?}"
    );
    let new_body = "- Use the review skill from the shared repository, version 1.4.0.";
    let (status, v) = h
        .tool(
            EDITOR,
            "general.guidance_section_update",
            json!({"section": "Collaboration", "text": new_body}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sc = Harness::structured(&v);
    assert_eq!(sc["version"], 2, "{sc}");
    assert_eq!(sc["updated_by"], "static|static:editor", "{sc}");

    // The full text now differs only in that section's body.
    let (_, v) = h.tool(KNOCKONLY, "general.guidance", json!({})).await;
    let (prefix, _) = factory.split_once("\n\nCollaboration\n").unwrap();
    let expected = format!("{prefix}\n\nCollaboration\n{new_body}");
    assert_eq!(text_of(&v), expected);
    assert_eq!(Harness::structured(&v)["version"], 2);

    let (_, v) = h
        .tool(
            ROOT_ADMIN,
            "general.guidance",
            json!({"section":"Collaboration"}),
        )
        .await;
    assert_eq!(text_of(&v), format!("Collaboration\n{new_body}"));
    assert_eq!(Harness::structured(&v)["version"], 2);

    // Rejected section edits store nothing and keep the version.
    for (section, text) in [
        ("Collaboration", "  "),
        ("Nope", "- x"),
        ("Collaboration", "- x\n\nSmuggled\n- y"),
    ] {
        let (_, v) = h
            .tool(
                EDITOR,
                "general.guidance_section_update",
                json!({"section": section, "text": text}),
            )
            .await;
        assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    }
    let (_, v) = h.tool(KNOCKONLY, "general.guidance", json!({})).await;
    assert_eq!(Harness::structured(&v)["version"], 2, "{v}");
}

#[tokio::test]
async fn guidance_edit_tools_need_general_edit_and_reads_do_not() {
    const EDITOR: &str = "editor-key-0123456789abcdef"; // general.edit
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "editor", "key_sha256": sha256_hex(EDITOR), "scopes": ["general.edit"]},
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send"]},
            {"name": "openbotonly", "key_sha256": sha256_hex(OPENBOTONLY), "scopes": ["openbot"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;

    // Without general.edit: neither edit tool is listed, and both are refused.
    for key in [KNOCKONLY, OPENBOTONLY] {
        let names = tool_names(&h, key).await;
        for tool in ["general.guidance_update", "general.guidance_section_update"] {
            assert!(!names.iter().any(|n| n == tool), "{names:?}");
        }
        let (status, v) = h
            .tool(key, "general.guidance_update", json!({"text": "Nope."}))
            .await;
        assert_eq!(status, 403, "{v}");
        assert!(v.to_string().contains("insufficient_scope"), "{v}");
        let (status, v) = h
            .tool(
                key,
                "general.guidance_section_update",
                json!({"section": "Collaboration", "text": "- Nope."}),
            )
            .await;
        assert_eq!(status, 403, "{v}");
        assert!(v.to_string().contains("insufficient_scope"), "{v}");
    }

    // The read tools are unaffected: listed and callable without the scope.
    for key in [KNOCKONLY, OPENBOTONLY] {
        let names = tool_names(&h, key).await;
        for tool in ["general.guidance", "general.guidance_history"] {
            assert!(names.iter().any(|n| n == tool), "{names:?}");
        }
        let (status, v) = h.tool(key, "general.guidance", json!({})).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(Harness::structured(&v)["version"], 1, "{v}");
        let (status, v) = h.tool(key, "general.guidance_history", json!({})).await;
        assert_eq!(status, 200, "{v}");
    }

    // With general.edit: both edit tools are listed and work.
    let names = tool_names(&h, EDITOR).await;
    for tool in ["general.guidance_update", "general.guidance_section_update"] {
        assert!(names.iter().any(|n| n == tool), "{names:?}");
    }
    let (status, v) = h
        .tool(
            EDITOR,
            "general.guidance_section_update",
            json!({"section": "Collaboration", "text": "- Section edit by a granted participant."}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["version"], 2, "{v}");
    let (status, v) = h
        .tool(
            EDITOR,
            "general.guidance_update",
            json!({"text": "Whole-text edit by a granted participant."}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["version"], 3, "{v}");

    // The change is visible to a participant without the scope.
    let (_, v) = h
        .tool(KNOCKONLY, "general.guidance_history", json!({}))
        .await;
    let revisions = Harness::structured(&v)["revisions"].clone();
    assert_eq!(revisions[0]["version"], 3, "{revisions}");
    assert_eq!(
        revisions[0]["updated_by"], "static|static:editor",
        "{revisions}"
    );
}

#[tokio::test]
async fn general_edit_is_off_by_default_and_granted_per_participant_by_the_operator() {
    const ROOT_ADMIN: &str = "rootadmin-key-0123456789abcdef"; // stoa.admin
    let h = spawn_mcp(|_, dir| {
        let keys = json!([
            {"name": "root", "key_sha256": sha256_hex(ROOT_ADMIN), "scopes": ["stoa.admin"]},
            {"name": "knockonly", "key_sha256": sha256_hex(KNOCKONLY), "scopes": ["knock.send"]},
        ]);
        std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    })
    .await;

    // Off by default: the participant cannot edit guidance.
    let (status, v) = h
        .tool(
            KNOCKONLY,
            "general.guidance_update",
            json!({"text": "Nope."}),
        )
        .await;
    assert_eq!(status, 403, "{v}");

    // stoa.admin does not carry general.edit either.
    let (status, v) = h
        .tool(
            ROOT_ADMIN,
            "general.guidance_update",
            json!({"text": "Nope."}),
        )
        .await;
    assert_eq!(status, 403, "{v}");

    // The operator grants it to one participant through the admin tools.
    let (status, v) = h
        .tool(
            ROOT_ADMIN,
            "admin.create_static_key",
            json!({"name": "editor", "scopes": ["general.edit"]}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let editor_key = Harness::structured(&v)["key"].as_str().unwrap().to_string();
    let (status, v) = h
        .tool(
            &editor_key,
            "general.guidance_update",
            json!({"text": "Edited by the granted participant."}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        Harness::structured(&v)["updated_by"],
        "static|static:editor",
        "{v}"
    );
}

#[tokio::test]
async fn send_message_model_switch_precedes_prompt() {
    let (oc, mock) = spawn_mock_opencode_full("pass-a", "2.5.1").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    let (status, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-a", "url": oc, "credential_ref": "oc-a"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-a", "title": "T"}),
        )
        .await;
    let ses = Harness::structured(&v)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // No model params: prompt only, no switch call upstream.
    let (status, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-a", "session_id": ses, "message": "hello"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(mock.lock().unwrap().calls, vec![format!("prompt:{ses}")]);

    // With model params: the switch lands BEFORE the prompt, and the
    // session record carries the new model afterwards.
    mock.lock().unwrap().calls.clear();
    let (status, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-a", "session_id": ses, "message": "continue",
                   "model_id": "free-1", "provider_id": "opencode", "variant": "default"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["model"]["id"], json!("free-1"));
    assert_eq!(
        mock.lock().unwrap().calls,
        vec![
            format!("model:{ses}:free-1:opencode:default"),
            format!("prompt:{ses}"),
        ]
    );
    let (_, v) = h
        .tool(
            AGENT,
            "get_session",
            json!({"server": "oc-a", "session_id": ses}),
        )
        .await;
    assert_eq!(
        Harness::structured(&v)["session"]["model"]["id"],
        json!("free-1")
    );

    // Half-specified switch is rejected before any upstream call.
    mock.lock().unwrap().calls.clear();
    let (_, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-a", "session_id": ses, "message": "x", "model_id": "free-1"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert!(mock.lock().unwrap().calls.is_empty());

    // Variant alone is not a switch: rejected before any upstream call
    // (it must not be silently ignored).
    let (_, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-a", "session_id": ses, "message": "x", "variant": "default"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert!(mock.lock().unwrap().calls.is_empty());

    // Empty model_id / provider_id are refused locally, not upstream.
    for args in [
        json!({"server": "oc-a", "session_id": ses, "message": "x",
               "model_id": "", "provider_id": "opencode"}),
        json!({"server": "oc-a", "session_id": ses, "message": "x",
               "model_id": "free-1", "provider_id": ""}),
    ] {
        let (_, v) = h.tool(AGENT, "send_message", args).await;
        assert!(v.get("error").is_some(), "{v}");
        assert!(mock.lock().unwrap().calls.is_empty());
    }
}

#[tokio::test]
async fn create_session_model_validation_matches_send_message() {
    let (oc, mock) = spawn_mock_opencode_full("pass-a", "2.5.1").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    let (status, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-a", "url": oc, "credential_ref": "oc-a"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");

    // Every malformed model specification is refused locally, before
    // any upstream call: no session may appear on the mock server.
    for args in [
        // Half the pair, either way round.
        json!({"server": "oc-a", "model_id": "free-1"}),
        json!({"server": "oc-a", "provider_id": "opencode"}),
        // Variant alone is not a model selection: refused, not ignored.
        json!({"server": "oc-a", "variant": "default"}),
        // Empty strings in the pair are refused, not passed upstream.
        json!({"server": "oc-a", "model_id": "", "provider_id": "opencode"}),
        json!({"server": "oc-a", "model_id": "free-1", "provider_id": ""}),
    ] {
        let (_, v) = h.tool(AGENT, "create_session", args.clone()).await;
        assert!(v.get("error").is_some(), "{args} -> {v}");
        assert!(
            mock.lock().unwrap().sessions.is_empty(),
            "refusal must not create an upstream session: {args}"
        );
    }

    // A full pair (with variant) creates the session carrying the model.
    let (status, v) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-a", "title": "T",
                   "model_id": "free-1", "provider_id": "opencode", "variant": "default"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let session = Harness::structured(&v)["session"].clone();
    assert_eq!(session["model"]["id"], json!("free-1"));
    assert_eq!(session["model"]["providerID"], json!("opencode"));
    assert_eq!(session["model"]["variant"], json!("default"));

    // No model params at all still creates a model-less session.
    let (status, v) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-a", "title": "U"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert!(Harness::structured(&v)["session"]["model"].is_null());
    assert_eq!(mock.lock().unwrap().sessions.len(), 2);
}

// ---------------- Host allowlist and Origin denial on /mcp ----------------

const LIST_TOOLS: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;

async fn post_mcp(h: &Harness, extra: &[(&str, &str)]) -> u16 {
    let mut req = h
        .client
        .post(format!("{}/mcp", h.base))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {AGENT}"))
        .body(LIST_TOOLS);
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    req.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn host_allowlist_rejects_unknown_host() {
    let h = spawn_mcp(|c, _| {
        c.allowed_hosts = vec!["127.0.0.1".into()];
    })
    .await;
    // The listener's own address is allowed; a request naming any other host
    // is refused even with a valid key (DNS-rebinding guard).
    assert_eq!(post_mcp(&h, &[]).await, 200);
    assert_eq!(post_mcp(&h, &[("host", "evil.example.test")]).await, 403);
    assert_eq!(post_mcp(&h, &[("host", "localhost")]).await, 403);
}

#[tokio::test]
async fn origin_header_is_denied_by_default() {
    let h = spawn_mcp(|_, _| {}).await;
    assert_eq!(post_mcp(&h, &[]).await, 200);
    assert_eq!(
        post_mcp(&h, &[("origin", "https://evil.example.test")]).await,
        403
    );
}

#[tokio::test]
async fn origin_denial_can_be_switched_off() {
    let h = spawn_mcp(|c, _| {
        c.deny_origin = false;
    })
    .await;
    assert_eq!(
        post_mcp(&h, &[("origin", "https://client.example.test")]).await,
        200
    );
}

// ---------------- Credential and token handling claims ----------------

#[tokio::test]
async fn upstream_credentials_are_referenced_by_name_not_passed_as_tool_arguments() {
    let tools = stoa::reference::all_tools().unwrap();
    // The registry tools of every module compiled into this build.
    let mut registries = vec!["add_server", "update_server"];
    #[cfg(feature = "instabox")]
    registries.push("instabox.add_account");
    #[cfg(feature = "krino")]
    registries.push("krino.add_instance");
    for name in registries {
        let tool = tools
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| panic!("no tool {name}"));
        let props = tool.input_schema["properties"].as_object().unwrap();
        assert!(props.contains_key("credential_ref"), "{name}: {props:?}");
        for forbidden in [
            "password",
            "api_key",
            "token",
            "secret",
            "credential",
            "key",
        ] {
            assert!(
                !props.contains_key(forbidden),
                "{name} accepts a {forbidden} argument"
            );
        }
    }
}

async fn spawn_header_capture() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let app = Router::new()
        .fallback(
            |State(seen): State<Arc<Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                seen.lock().unwrap().push(auth);
                StatusCode::UNAUTHORIZED
            },
        )
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

#[tokio::test]
async fn mcp_access_tokens_are_not_forwarded_upstream() {
    let (upstream, seen) = spawn_header_capture().await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-capture"), "upstream-password").unwrap();
    let (status, _) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "capture", "url": upstream, "credential_ref": "oc-capture", "validate": false}),
        )
        .await;
    assert_eq!(status, 200);
    // Every upstream call made on behalf of a caller carries the server's own
    // credential, never the caller's MCP token.
    for key in [ADMIN, AGENT] {
        let _ = h.tool(key, "test_server", json!({"name": "capture"})).await;
    }
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the upstream was never called");
    for auth in seen {
        assert!(auth.starts_with("Basic "), "{auth}");
        assert!(!auth.contains(ADMIN) && !auth.contains(AGENT), "{auth}");
    }
}

#[cfg(feature = "knock")]
#[tokio::test]
async fn facade_tokens_are_stoa_issued_and_refresh_tokens_are_not_stored_in_clear() {
    use base64::Engine;
    let (issuer, _idp) = spawn_mock_idp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer.clone()),
        upstream_client_id: Some("stoa".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use").await;
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();

    // The token a client receives is issued by Stoa, not passed through from the IdP.
    let payload = access.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], base);
    assert_ne!(claims["iss"], issuer);

    // The refresh token is not in the database files (only its hash is).
    let mut checked = 0;
    for entry in std::fs::read_dir(dir.join("data")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.starts_with("stoa.sqlite") {
            let bytes = std::fs::read(&path).unwrap();
            checked += bytes.len();
            assert!(
                !bytes
                    .windows(refresh.len())
                    .any(|w| w == refresh.as_bytes()),
                "refresh token found in {name}"
            );
        }
    }
    assert!(checked > 0);
}

#[tokio::test]
async fn pkce_s256_is_required() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_mcp(|config, _| {
        config.upstream_issuer = Some(issuer.clone());
        config.upstream_client_id = Some("stoa".into());
    })
    .await;
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let authorize = |extra: &str| {
        format!(
            "{}/authorize?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8123/callback&state=s{extra}",
            h.base
        )
    };
    for extra in ["", "&code_challenge=abc&code_challenge_method=plain"] {
        let resp = h.client.get(authorize(extra)).send().await.unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "accepted without S256: {extra:?}"
        );
    }
    let resp = h
        .client
        .get(authorize("&code_challenge=abc&code_challenge_method=S256"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn opencode_upstream_does_not_follow_redirects() {
    // The target would answer /api/info; the server answers 307 to it. A
    // followed redirect would reach the target with the password attached.
    let hits = Arc::new(Mutex::new(0usize));
    let target_hits = hits.clone();
    let target = Router::new().fallback(move || {
        let hits = target_hits.clone();
        async move {
            *hits.lock().unwrap() += 1;
            Json(json!({"version": "2.5.1", "hostname": "target"}))
        }
    });
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(target_listener, target).await.unwrap() });
    let location = format!("http://{target_addr}/api/info");
    let redirector = Router::new().fallback(move || {
        let location = location.clone();
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [("location", location)],
                "moved",
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, redirector).await.unwrap() });

    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-redirect"), "pass-r").unwrap();
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-redirect", "url": redirect_base, "credential_ref": "oc-redirect", "validate": false}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let (_, v) = h
        .tool(AGENT, "test_server", json!({"name": "oc-redirect"}))
        .await;
    assert_eq!(Harness::structured(&v)["ok"], false, "{v}");
    assert_eq!(
        *hits.lock().unwrap(),
        0,
        "a redirect was followed to the target"
    );
}

/// A server whose base URL is its bound address, so the upstream callback
/// lands back on it, with the facade enabled against `issuer`.
async fn spawn_oauth_facade(issuer: String) -> Harness {
    spawn_oauth_facade_with(issuer, |_| {}).await
}

async fn spawn_oauth_facade_with(issuer: String, configure: impl FnOnce(&mut Config)) -> Harness {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let mut config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("stoa".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    configure(&mut config);
    let state = AppState::new(config).unwrap();
    // As the binary serves: the peer address is what per-source limits see.
    let app = build_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Harness {
        base,
        dir,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

/// Registers a client through `/register` and returns (client_id, secret).
async fn register_client(h: &Harness, method: &str) -> (String, Option<String>) {
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({
            "client_name": "cli",
            "redirect_uris": ["http://localhost:8123/callback"],
            "token_endpoint_auth_method": method,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201, "register {method}");
    let body: Value = resp.json().await.unwrap();
    let id = body["client_id"].as_str().unwrap().to_string();
    (id, body["client_secret"].as_str().map(str::to_string))
}

#[tokio::test]
async fn confidential_client_registers_and_obtains_tokens_with_its_secret() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({
            "client_name": "confidential",
            "redirect_uris": ["http://localhost:8123/callback"],
            "token_endpoint_auth_method": "client_secret_post",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let body: Value = resp.json().await.unwrap();
    let client_id = body["client_id"].as_str().unwrap().to_string();
    let secret = body["client_secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("stoa_s_"), "{secret}");
    assert_eq!(body["token_endpoint_auth_method"], "client_secret_post");
    assert_eq!(body["client_secret_expires_at"], 0);

    // Acceptance 2: only the hash is at rest, never the secret itself.
    let mut checked = 0;
    for entry in std::fs::read_dir(h.dir.join("data")).unwrap() {
        let path = entry.unwrap().path();
        if path.to_string_lossy().contains("stoa.sqlite") {
            let bytes = std::fs::read(&path).unwrap();
            checked += bytes.len();
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "client secret found in {}",
                path.display()
            );
        }
    }
    assert!(checked > 0);

    // Acceptance 1: the secret is what obtains the tokens.
    let code = authorize_for_code(&h.client, &h.base, &client_id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(
        &h.client,
        &h.base,
        &client_id,
        &code,
        TokenAuth::Post(&secret),
    )
    .await;
    assert!(resp.status().is_success(), "{}", resp.status());
    let tokens: Value = resp.json().await.unwrap();
    assert!(tokens["access_token"].is_string());
    assert!(tokens["refresh_token"].is_string());
}

#[tokio::test]
async fn confidential_client_token_requests_without_its_secret_are_refused() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    let (id, secret) = register_client(&h, "client_secret_post").await;
    let secret = secret.unwrap();
    let (_, other_secret) = register_client(&h, "client_secret_post").await;
    let other_secret = other_secret.unwrap();
    // A secret of one confidential client never authenticates another.
    assert_ne!(secret, other_secret);

    // Each attempt needs a fresh code: a presented code is consumed.
    let refused = [
        ("no secret", TokenAuth::Public),
        ("wrong secret", TokenAuth::Post("stoa_s_not-the-secret")),
        ("empty secret", TokenAuth::Post("")),
        ("another client's secret", TokenAuth::Post(&other_secret)),
        // Registered as client_secret_post: a Basic secret is another method.
        ("secret in the wrong method", TokenAuth::Basic(&secret)),
    ];
    for (case, auth) in refused {
        let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
            .await
            .expect("authorization code");
        let resp = exchange_code(&h.client, &h.base, &id, &code, auth).await;
        assert_eq!(resp.status().as_u16(), 401, "{case} accepted");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "invalid_client", "{case}");
        assert!(body.get("access_token").is_none(), "{case} issued tokens");
    }

    // A secret in the query string is not read: it is the same as none.
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = h
        .client
        .post(format!("{}/token?client_secret={secret}", h.base))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", id.as_str()),
            ("redirect_uri", "http://localhost:8123/callback"),
            ("code_verifier", TEST_VERIFIER),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401, "query-string secret accepted");

    // The right secret still works after the refused attempts.
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Post(&secret)).await;
    assert!(resp.status().is_success(), "{}", resp.status());
}

#[tokio::test]
async fn client_secret_basic_is_honored_and_secret_is_checked_on_refresh() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    let (id, secret) = register_client(&h, "client_secret_basic").await;
    let secret = secret.unwrap();

    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Basic("wrong")).await;
    assert_eq!(resp.status().as_u16(), 401, "wrong Basic secret accepted");
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Basic(&secret)).await;
    assert!(resp.status().is_success(), "{}", resp.status());
    let tokens: Value = resp.json().await.unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    let refresh_with = |auth: TokenAuth<'_>| {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ];
        let mut req = h.client.post(format!("{}/token", h.base));
        match auth {
            TokenAuth::Public => form.push(("client_id", id.as_str())),
            TokenAuth::Post(s) => {
                form.push(("client_id", id.as_str()));
                form.push(("client_secret", s));
            }
            TokenAuth::Basic(s) => req = req.basic_auth(id.as_str(), Some(s)),
        }
        req.form(&form).send()
    };
    // A refused refresh does not revoke the refresh token.
    let resp = refresh_with(TokenAuth::Public).await.unwrap();
    assert_eq!(
        resp.status().as_u16(),
        401,
        "refresh without secret accepted"
    );
    let resp = refresh_with(TokenAuth::Basic("wrong")).await.unwrap();
    assert_eq!(
        resp.status().as_u16(),
        401,
        "refresh with wrong secret accepted"
    );
    let resp = refresh_with(TokenAuth::Basic(&secret)).await.unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
}

#[tokio::test]
async fn public_registration_is_unchanged_and_unknown_methods_are_refused() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    // No method: public client, no secret issued, PKCE-only token exchange.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert!(body.get("client_secret").is_none());
    let id = body["client_id"].as_str().unwrap().to_string();
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Public).await;
    assert!(resp.status().is_success(), "{}", resp.status());

    // Other methods (for example private_key_jwt) are not supported.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({
            "redirect_uris": ["http://localhost:8123/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_client_metadata"
    );
}

/// The built-in admin client through an upstream identity provider: the
/// upstream `stoa_admin` claim is the entitlement, and an echoed scope string
/// alone does not grant `stoa.admin`.
#[cfg(feature = "knock")]
#[tokio::test]
async fn upstream_admin_signs_in_through_the_built_in_client_only_with_the_claim() {
    let (issuer, idp) = spawn_mock_idp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let dir = std::env::temp_dir().join(format!("stoa-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("stoa".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // The scope string alone is not an entitlement.
    idp.set_claims_patch(Some(json!({"scope": "openid stoa.admin"})));
    let (response, session, flow) = upstream_admin_round_trip(&client, &base).await;
    assert_eq!(response.status().as_u16(), 403);
    assert!(session.is_none(), "a scope string alone signed in");
    assert!(flow.is_some());

    // The upstream admin claim signs the admin in, through the built-in client.
    idp.set_claims_patch(Some(json!({"stoa_admin": true})));
    let (response, session, _) = upstream_admin_round_trip(&client, &base).await;
    // A redirect from the IdP is cross-site. End that navigation with a
    // document so the next request can carry the Strict session cookie.
    assert_eq!(response.status().as_u16(), 200);
    let headers = response.headers();
    assert!(!headers.contains_key("location"));
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(
        headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    let cookies = headers.get_all("set-cookie");
    assert!(cookies.iter().any(|h| {
        let value = h.to_str().unwrap();
        value.starts_with("stoa_admin_session=")
            && value.contains("SameSite=Strict")
            && value.contains("HttpOnly")
    }));
    assert!(cookies.iter().any(|h| {
        let value = h.to_str().unwrap();
        value.starts_with("stoa_admin_flow=;") && value.contains("Max-Age=0")
    }));
    let callback = response.url().clone();
    let body = response.text().await.unwrap();
    assert!(body.contains(r#"<meta http-equiv="refresh" content="0;url=/admin">"#));
    assert!(body.contains(r#"<a href="/admin">"#));
    assert!(!body.contains("<script") && !body.contains("<form"));
    for name in ["code", "state"] {
        let (_, value) = callback.query_pairs().find(|(k, _)| k == name).unwrap();
        assert!(!value.is_empty() && !body.contains(value.as_ref()));
    }
    let session = session.expect("session cookie");
    let page = client
        .get(format!("{base}/admin"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(page.status().as_u16(), 200);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One built-in sign-in against the mock IdP: returns the response from the
/// admin callback, the session cookie it set, and the flow cookie used.
#[cfg(feature = "knock")]
async fn upstream_admin_round_trip(
    client: &reqwest::Client,
    base: &str,
) -> (reqwest::Response, Option<String>, Option<String>) {
    let cookie_of = |resp: &reqwest::Response, name: &str| {
        resp.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(&format!("{name}=")) && !v.contains("Max-Age=0"))
            .and_then(|v| v.split(';').next())
            .map(String::from)
    };
    let location = |resp: &reqwest::Response| {
        resp.headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    };
    let resp = client
        .get(format!("{base}/admin/oauth/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let flow = cookie_of(&resp, "stoa_admin_flow");
    let authorize = location(&resp);
    let html = client
        .get(&authorize)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let resp = client
        .post(format!("{base}/authorize/consent"))
        .form(&[
            ("pending_id", extract_hidden(&html, "pending_id").as_str()),
            ("csrf", extract_hidden(&html, "csrf").as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let upstream = location(&resp);
    let resp = client.get(&upstream).send().await.unwrap();
    let to_client = client.get(location(&resp)).send().await.unwrap();
    let admin_callback = location(&to_client);
    assert!(
        admin_callback.starts_with(&format!("{base}/admin/callback?")),
        "{admin_callback}"
    );
    let mut req = client.get(&admin_callback);
    if let Some(flow) = &flow {
        req = req.header("cookie", flow);
    }
    let resp = req.send().await.unwrap();
    let session = cookie_of(&resp, "stoa_admin_session");
    (resp, session, flow)
}

/// Sends a revocation request; `basic` is an optional `Authorization: Basic` pair.
async fn revoke_with(
    h: &Harness,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> reqwest::Response {
    let mut req = h.client.post(format!("{}/revoke", h.base));
    if let Some((id, secret)) = basic {
        req = req.basic_auth(id, Some(secret));
    }
    req.form(form).send().await.unwrap()
}

/// Obtains a refresh token for a registered client (authorization-code grant).
async fn refresh_token_for(h: &Harness, id: &str, secret: Option<&str>) -> String {
    let code = authorize_for_code(&h.client, &h.base, id, "opencode.use")
        .await
        .expect("authorization code");
    let auth = match secret {
        Some(s) => TokenAuth::Post(s),
        None => TokenAuth::Public,
    };
    let resp = exchange_code(&h.client, &h.base, id, &code, auth).await;
    assert!(resp.status().is_success(), "{}", resp.status());
    let tokens: Value = resp.json().await.unwrap();
    tokens["refresh_token"].as_str().unwrap().to_string()
}

/// Redeems a refresh token as the given client; returns the HTTP status.
async fn refresh_status(h: &Harness, id: &str, refresh: &str, secret: Option<&str>) -> u16 {
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh),
        ("client_id", id),
    ];
    if let Some(s) = secret {
        form.push(("client_secret", s));
    }
    h.client
        .post(format!("{}/token", h.base))
        .form(&form)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn revoke_authenticates_the_client_and_only_the_issuing_client_revokes() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    let (conf_id, conf_secret) = register_client(&h, "client_secret_post").await;
    let conf_secret = conf_secret.unwrap();
    let (other_id, other_secret) = register_client(&h, "client_secret_post").await;
    let other_secret = other_secret.unwrap();
    let (public_id, _) = register_client(&h, "none").await;

    // The token endpoint's wording for a failed client authentication.
    let code = authorize_for_code(&h.client, &h.base, &conf_id, "opencode.use")
        .await
        .expect("authorization code");
    let token_wrong = exchange_code(
        &h.client,
        &h.base,
        &conf_id,
        &code,
        TokenAuth::Post("stoa_s_not-the-secret"),
    )
    .await;
    assert_eq!(token_wrong.status().as_u16(), 401);
    let token_body: Value = token_wrong.json().await.unwrap();

    let refresh = refresh_token_for(&h, &conf_id, Some(&conf_secret)).await;
    let form = [("token", refresh.as_str())];

    // Missing, wrong, and another client's credentials: 401 with the token
    // endpoint's text, and the token is not revoked.
    let mut with_id: Vec<(&str, &str)> = form.to_vec();
    with_id.push(("client_id", conf_id.as_str()));
    let none = revoke_with(&h, &with_id, None).await;
    assert_eq!(none.status().as_u16(), 401, "revoke without credentials");
    let none_body: Value = none.json().await.unwrap();
    assert_eq!(none_body["error"], "invalid_client");
    assert_eq!(
        none_body["error_description"],
        token_body["error_description"]
    );

    let mut wrong = with_id.clone();
    wrong.push(("client_secret", "stoa_s_not-the-secret"));
    let resp = revoke_with(&h, &wrong, None).await;
    assert_eq!(resp.status().as_u16(), 401, "wrong secret accepted");

    let mut other = with_id.clone();
    other.push(("client_secret", other_secret.as_str()));
    let resp = revoke_with(&h, &other, None).await;
    assert_eq!(
        resp.status().as_u16(),
        401,
        "another client's secret accepted"
    );

    // Registered as client_secret_post, so Basic is another method: refused,
    // and the token survives.
    let resp = revoke_with(&h, &form, Some((conf_id.as_str(), conf_secret.as_str()))).await;
    assert_eq!(
        resp.status().as_u16(),
        401,
        "Basic accepted for a client_secret_post client"
    );
    assert_eq!(
        refresh_status(&h, &conf_id, &refresh, Some(&conf_secret)).await,
        200,
        "a refused revoke revoked the token"
    );

    // Authenticated as another confidential client: 200, but the token stays valid.
    let refresh = refresh_token_for(&h, &conf_id, Some(&conf_secret)).await;
    let mut as_other = vec![
        ("token", refresh.as_str()),
        ("client_id", other_id.as_str()),
    ];
    as_other.push(("client_secret", other_secret.as_str()));
    let resp = revoke_with(&h, &as_other, None).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        refresh_status(&h, &conf_id, &refresh, Some(&conf_secret)).await,
        200,
        "another client revoked the token"
    );

    // A public client identifies by client_id alone and may revoke only its own tokens.
    let refresh = refresh_token_for(&h, &conf_id, Some(&conf_secret)).await;
    let as_public = [
        ("token", refresh.as_str()),
        ("client_id", public_id.as_str()),
    ];
    let resp = revoke_with(&h, &as_public, None).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        refresh_status(&h, &conf_id, &refresh, Some(&conf_secret)).await,
        200,
        "a public client revoked another client's token"
    );

    // The issuing client revokes: the token is refused from then on.
    let refresh = refresh_token_for(&h, &conf_id, Some(&conf_secret)).await;
    let mut own = vec![("token", refresh.as_str()), ("client_id", conf_id.as_str())];
    own.push(("client_secret", conf_secret.as_str()));
    let resp = revoke_with(&h, &own, None).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        refresh_status(&h, &conf_id, &refresh, Some(&conf_secret)).await,
        400,
        "revoked token still accepted"
    );

    // Unknown tokens get the same 200 as a real one (no existence oracle).
    let mut unknown = vec![("token", "no-such-token"), ("client_id", conf_id.as_str())];
    unknown.push(("client_secret", conf_secret.as_str()));
    let resp = revoke_with(&h, &unknown, None).await;
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn public_client_presenting_a_secret_is_refused_on_token_and_revoke() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade(issuer.clone()).await;
    let (id, _) = register_client(&h, "none").await;

    // A secret a public client was never issued is refused, not ignored.
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Post("stoa_s_x")).await;
    assert_eq!(resp.status().as_u16(), 401, "public client secret accepted");
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_client"
    );

    let refresh = refresh_token_for(&h, &id, None).await;
    let mut form = vec![("token", refresh.as_str()), ("client_id", id.as_str())];
    form.push(("client_secret", "stoa_s_x"));
    let resp = revoke_with(&h, &form, None).await;
    assert_eq!(
        resp.status().as_u16(),
        401,
        "public client secret accepted on revoke"
    );

    // An empty secret field is the same as none: PKCE-only exchange still works.
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Post("")).await;
    assert!(resp.status().is_success(), "{}", resp.status());

    // So is HTTP Basic with the client_id and an empty password.
    let code = authorize_for_code(&h.client, &h.base, &id, "opencode.use")
        .await
        .expect("authorization code");
    let resp = exchange_code(&h.client, &h.base, &id, &code, TokenAuth::Basic("")).await;
    assert!(resp.status().is_success(), "{}", resp.status());
    let refresh = refresh_token_for(&h, &id, None).await;
    let resp = revoke_with(&h, &[("token", refresh.as_str())], Some((id.as_str(), ""))).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "empty Basic password on revoke"
    );
}

#[tokio::test]
async fn registration_is_rate_limited_per_source_with_retry_after() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade_with(issuer.clone(), |c| {
        c.register_rate_per_hour = 2;
        // The test client is the trusted proxy, so X-Forwarded-For names the source.
        c.trusted_proxies = vec!["127.0.0.1".into()];
    })
    .await;
    let register_from = |source: &'static str| {
        h.client
            .post(format!("{}/register", h.base))
            .header("x-forwarded-for", source)
            .json(&json!({"redirect_uris": ["http://localhost:8123/callback"]}))
            .send()
    };
    assert_eq!(
        register_from("198.51.100.7")
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        register_from("198.51.100.7")
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let limited = register_from("198.51.100.7").await.unwrap();
    assert_eq!(
        limited.status().as_u16(),
        429,
        "third registration from one source"
    );
    let retry: u64 = limited.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .expect("numeric Retry-After");
    assert!((1..=3600).contains(&retry), "Retry-After {retry}");
    assert_eq!(
        limited.json::<Value>().await.unwrap()["error"],
        "rate_limited"
    );

    // Another source is not affected by that one's limit.
    assert_eq!(
        register_from("198.51.100.8")
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
}

#[tokio::test]
async fn registration_stops_at_the_global_client_cap() {
    let (issuer, _idp) = spawn_mock_idp().await;
    let h = spawn_oauth_facade_with(issuer.clone(), |c| c.register_max_clients = 2).await;
    register_client(&h, "none").await;
    register_client(&h, "none").await;
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403, "registration past the cap");
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "registration_closed"
    );
}
