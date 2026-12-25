//! Phase 2: OpenBot channel events on the generic MCP
//! Events surface. A pinned host's channel changes register as the
//! `openbot.channel_changed` event type and deliver through the same
//! subscribe/challenge/signed-webhook machinery as knock.message.
//! Local mock callbacks only.
#![cfg(all(feature = "knock", feature = "openbot"))]

mod common;
use common::rand_suffix;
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
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const ALICE: &str = "alice-key-0123456789abcdef"; // knock.send
const OPENBOT: &str = "openbot-key-0123456789abc"; // openbot
const WHSEC: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

// ---------------- mock callback (mirrors tests/knock.rs) ----------------
#[derive(Default)]
struct Callback {
    hits: Vec<(HeaderMap, Value)>,
}

async fn spawn_callback(state: Arc<Mutex<Callback>>) -> String {
    let app =
        Router::new()
            .route(
                "/hook",
                post(
                    |State(s): State<Arc<Mutex<Callback>>>,
                     h: HeaderMap,
                     Json(body): Json<Value>| async move {
                        s.lock().unwrap().hits.push((h, body.clone()));
                        if body.get("type").and_then(|v| v.as_str()) == Some("verification") {
                            let challenge = body
                                .get("challenge")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            return Json(json!({"challenge": challenge})).into_response();
                        }
                        (StatusCode::OK, Json(json!({"ok": true}))).into_response()
                    },
                ),
            )
            .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}/hook")
}

fn channel_hits(cb: &Arc<Mutex<Callback>>) -> Vec<(HeaderMap, Value)> {
    cb.lock()
        .unwrap()
        .hits
        .iter()
        .filter(|(_, b)| b.get("name").and_then(|v| v.as_str()) == Some("openbot.channel_changed"))
        .cloned()
        .collect()
}

fn verify_signature(headers: &HeaderMap, body: &Value, secret: &str) -> bool {
    let id = headers.get("webhook-id").unwrap().to_str().unwrap();
    let ts: i64 = headers
        .get("webhook-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let expected = stoa::knock::sign(
        &stoa::knock::decode_whsec_secret(secret).unwrap(),
        id,
        ts,
        &serde_json::to_vec(body).unwrap(),
    );
    headers
        .get("webhook-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .split_whitespace()
        .any(|sig| sig == expected)
}

// ---------------- harness ----------------
struct Harness {
    base: String,
    client: reqwest::Client,
    state: Arc<AppState>,
}

async fn spawn_harness() -> Harness {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("stoa-obevents-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::create_dir_all(dir.join("obstate")).unwrap();
    let keys = json!([
        {"name": "alice", "key_sha256": sha256_hex(ALICE), "scopes": ["knock.send"]},
        {"name": "openbotter", "key_sha256": sha256_hex(OPENBOT), "scopes": ["openbot"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    // Pinned-host policy (private file, owner-only). It
    // deliberately carries no send_to / channel_send_to allowlists:
    // they gate nothing, and the send tools below must
    // still be visible.
    let policy = json!({"hosts": {"ubuntu7": {
        "fingerprint": "e".repeat(64),
    }}});
    let policy_path = dir.join("secrets/policy.json");
    std::fs::write(&policy_path, policy.to_string()).unwrap();
    std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        knock_rate_per_min: 600,
        knock_retry_base_ms: 1,
        openbot_policy_path: Some(policy_path),
        openbot_state_dir: Some(dir.join("obstate")),
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router_state = state.clone();
    tokio::spawn(async move {
        axum::serve(listener, build_router(router_state))
            .await
            .unwrap()
    });
    Harness {
        base: format!("http://{addr}"),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        state,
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
}

fn result_of(resp: &Value) -> Value {
    resp.get("result").cloned().unwrap_or(Value::Null)
}

fn structured(resp: &Value) -> Value {
    result_of(resp)
        .get("structuredContent")
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn openbot_channel_events_register_subscribe_deliver() {
    let harness = spawn_harness().await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // Registration/discovery: the openbot-scoped caller sees the new
    // type with the pinned host as the only selectable value; the
    // knock-only caller does not see it at all.
    let (_, resp) = harness.rpc(OPENBOT, "events/list", json!({})).await;
    let events = result_of(&resp)["events"].as_array().unwrap().clone();
    let channel = events
        .iter()
        .find(|e| e["name"] == json!("openbot.channel_changed"))
        .expect("openbot.channel_changed registered");
    assert_eq!(
        channel["inputSchema"]["properties"]["hostId"]["enum"],
        json!(["ubuntu7"])
    );
    assert_eq!(
        channel["payloadSchema"]["properties"]["kind"]["enum"],
        json!(["added", "changed", "archived"])
    );
    let (_, resp) = harness.rpc(ALICE, "events/list", json!({})).await;
    let events = result_of(&resp)["events"].as_array().unwrap().clone();
    assert!(
        events
            .iter()
            .all(|e| e["name"] != json!("openbot.channel_changed")),
        "knock-only caller must not discover the openbot type: {events:?}"
    );

    // The feed tool is live on the same surface (empty feed, host
    // not_started), and the send tools are visible under this policy
    // even though it pins the host with no send allowlists.
    let (_, resp) = harness
        .tool(OPENBOT, "openbot.read_channel_events", json!({}))
        .await;
    let feed = structured(&resp);
    assert_eq!(feed["events"], json!([]));
    assert_eq!(feed["hosts"][0]["hostId"], json!("ubuntu7"));
    assert_eq!(feed["hosts"][0]["state"], json!("not_started"));
    let (_, resp) = harness.rpc(OPENBOT, "tools/list", json!({})).await;
    let tools = result_of(&resp);
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"openbot.send_message"), "{names:?}");
    assert!(names.contains(&"openbot.send_channel_message"), "{names:?}");
    assert!(names.contains(&"openbot.read_channel_events"), "{names:?}");

    // Subscribe to an unpinned host: refused.
    let (_, resp) = harness
        .rpc(
            OPENBOT,
            "events/subscribe",
            json!({"name": "openbot.channel_changed", "arguments": {"hostId": "ghost"},
                   "delivery": {"mode": "webhook", "url": hook, "secret": WHSEC},
                   "cursor": null}),
        )
        .await;
    assert!(
        resp.get("error").is_some(),
        "unpinned host subscribe must fail: {resp}"
    );

    // Subscribe to the pinned host: challenge + persist, same
    // machinery as knock.message.
    let (_, resp) = harness
        .rpc(
            OPENBOT,
            "events/subscribe",
            json!({"name": "openbot.channel_changed", "arguments": {"hostId": "ubuntu7"},
                   "delivery": {"mode": "webhook", "url": hook, "secret": WHSEC},
                   "cursor": null}),
        )
        .await;
    let sub = result_of(&resp);
    assert!(
        sub["id"].as_str().unwrap_or_default().starts_with("sub_"),
        "subscribe result: {sub}"
    );

    // Publish a change record: signed delivery with the
    // MCP Events body shape, data carried field-for-field.
    let change = json!({
        "eventId": 7, "hostId": "ubuntu7", "channelId": "room",
        "channelName": "Room room", "revision": 4, "activeTasks": 2,
        "observedAt": 1797500000, "trigger": "event", "kind": "changed",
        "lastMessageAt": "2026-12-17T00:00:00Z",
    });
    let delivered = harness
        .state
        .knock
        .publish_event("openbot.channel_changed", "ubuntu7", "evt_ob7", &change)
        .await
        .unwrap();
    assert_eq!(delivered, 1);
    let hits = channel_hits(&cb);
    assert_eq!(hits.len(), 1);
    let (headers, body) = &hits[0];
    assert_eq!(body["eventId"], json!("evt_ob7"));
    assert_eq!(body["name"], json!("openbot.channel_changed"));
    assert_eq!(body["data"], change);
    assert_eq!(
        headers.get("webhook-id").unwrap().to_str().unwrap(),
        "evt_ob7"
    );
    assert!(verify_signature(headers, body, WHSEC));

    // A different host has no subscriptions: Ok(0), no delivery.
    let delivered = harness
        .state
        .knock
        .publish_event("openbot.channel_changed", "other", "evt_ob8", &change)
        .await
        .unwrap();
    assert_eq!(delivered, 0);
    assert_eq!(channel_hits(&cb).len(), 1);

    // Unsubscribe: the same deterministic-id path as knock.message;
    // afterwards publishing is a no-op again.
    let (_, resp) = harness
        .rpc(
            OPENBOT,
            "events/unsubscribe",
            json!({"name": "openbot.channel_changed", "arguments": {"hostId": "ubuntu7"},
                   "delivery": {"mode": "webhook", "url": hook}}),
        )
        .await;
    assert!(resp.get("error").is_none(), "unsubscribe: {resp}");
    let delivered = harness
        .state
        .knock
        .publish_event("openbot.channel_changed", "ubuntu7", "evt_ob9", &change)
        .await
        .unwrap();
    assert_eq!(delivered, 0);
    assert_eq!(channel_hits(&cb).len(), 1);
}
