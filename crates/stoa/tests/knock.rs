//! Knock bridge + openbot scaffold tests (features knock/openbot).
//! Local mock callbacks only — no live Muse/ChatGPT/agent is ever knocked.
#![cfg(feature = "knock")]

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

const ROOT: &str = "root-key-0123456789abcdef";
const KNOCK_ADMIN: &str = "knock-admin-0123456789abcdef";
const ALICE: &str = "alice-key-0123456789abcdef"; // knock.send
const BOB: &str = "bob-key-0123456789abcdef00"; // knock.send
const SENDER: &str = "sender-key-0123456789abcde"; // knock.send (agent token)
const UNSCOPED: &str = "unscoped-key-0123456789ab"; // opencode.use only
const OPENBOT: &str = "openbot-key-0123456789abc"; // openbot only
const WHSEC: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const WHSEC2: &str = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX";
const WHSEC3: &str = "whsec_GBkaGxwdHh8gISIjJCUmJygpKissLS4v";

// ---------------- mock callback ----------------
#[derive(Default)]
struct Callback {
    hits: Vec<(HeaderMap, Value)>,
    /// Statuses to return for knock.message posts, in order; then 200.
    message_statuses: Vec<u16>,
    bad_challenge_echo: bool,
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
                        let mut s = s.lock().unwrap();
                        s.hits.push((h, body.clone()));
                        if body.get("type").and_then(|v| v.as_str()) == Some("verification") {
                            let challenge = if s.bad_challenge_echo {
                                "wrong".to_string()
                            } else {
                                body.get("challenge")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string()
                            };
                            return Json(json!({"challenge": challenge})).into_response();
                        }
                        let status = if s.message_statuses.is_empty() {
                            200
                        } else {
                            s.message_statuses.remove(0)
                        };
                        (
                            StatusCode::from_u16(status).unwrap(),
                            Json(json!({"ok": true})),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}/hook")
}

fn message_hits(cb: &Arc<Mutex<Callback>>) -> Vec<(HeaderMap, Value)> {
    cb.lock()
        .unwrap()
        .hits
        .iter()
        .filter(|(_, b)| {
            // Generic webhook body has type=knock.message; MCP Events
            // delivery body has name=knock.message.
            b.get("type").and_then(|v| v.as_str()) == Some("knock.message")
                || b.get("name").and_then(|v| v.as_str()) == Some("knock.message")
        })
        .cloned()
        .collect()
}

fn challenge_hits(cb: &Arc<Mutex<Callback>>) -> Vec<(HeaderMap, Value)> {
    cb.lock()
        .unwrap()
        .hits
        .iter()
        .filter(|(_, b)| b.get("type").and_then(|v| v.as_str()) == Some("verification"))
        .cloned()
        .collect()
}

fn subscribe_params(hook: &str, secret: &str) -> Value {
    json!({"name": "knock.message", "arguments": {"label": "dot"},
           "delivery": {"mode": "webhook", "url": hook, "secret": secret},
           "cursor": null})
}

fn unsubscribe_params(hook: &str) -> Value {
    json!({"name": "knock.message", "arguments": {"label": "dot"},
           "delivery": {"mode": "webhook", "url": hook}})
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
    dir: std::path::PathBuf,
}

async fn spawn_harness(rate_per_min: u32) -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-knock-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "alice", "key_sha256": sha256_hex(ALICE), "scopes": ["knock.send"]},
        {"name": "bob", "key_sha256": sha256_hex(BOB), "scopes": ["knock.send"]},
        {"name": "agent-srv1", "key_sha256": sha256_hex(SENDER), "scopes": ["knock.send"]},
        {"name": "unscoped", "key_sha256": sha256_hex(UNSCOPED), "scopes": ["opencode.use"]},
        {"name": "openbotter", "key_sha256": sha256_hex(OPENBOT), "scopes": ["openbot"]},
        {"name": "root", "key_sha256": sha256_hex(ROOT), "scopes": ["stoa.admin"]},
        {"name": "knock-admin", "key_sha256": sha256_hex(KNOCK_ADMIN), "scopes": ["knock.admin"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        knock_rate_per_min: rate_per_min,
        knock_retry_base_ms: 1,
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    Harness {
        base: format!("http://{addr}"),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        dir,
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
    async fn knock_post(&self, key: Option<&str>, envelope: Value) -> (u16, Value) {
        let mut req = self
            .client
            .post(format!("{}/knock", self.base))
            .json(&envelope);
        if let Some(k) = key {
            req = req.header("authorization", format!("Bearer {k}"));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(json!({"raw": text})),
        )
    }
}

#[tokio::test]
async fn initial_challenge_advertises_knock_send() {
    // Regression: the initial WWW-Authenticate challenge used to name only
    // opencode.use. MCP clients treat the challenge scope as authoritative
    // for the initial authorization request (scope-selection strategy), so
    // ChatGPT requested only opencode.use and knock tools never appeared.
    let h = spawn_harness(60).await;
    let resp = h
        .client
        .post(format!("{}/mcp", h.base))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let challenge = resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    // The initial challenge advertises every compiled-in module's use
    // scope: clients treat it as authoritative for their
    // first authorization request.
    let mut expected = vec!["opencode.use", "knock.send"];
    #[cfg(feature = "openbot")]
    expected.push("openbot");
    #[cfg(feature = "instabox")]
    expected.push("instabox");
    #[cfg(feature = "krino")]
    expected.push("krino.use");
    #[cfg(feature = "feedback")]
    expected.push("feedback.use");
    let expected = format!("scope=\"{}\"", expected.join(" "));
    assert!(challenge.contains(&expected), "{challenge}");
}

fn envelope(to: &str, correlation_id: &str) -> Value {
    json!({
        "to": to,
        "from": {"kind": "opencode-session", "server": "srv1", "session_id": "ses_1"},
        "reply": {"via": "stoa", "server": "srv1", "session_id": "ses_1"},
        "correlation_id": correlation_id,
        "message": "work done",
        "hop_count": 0,
    })
}

fn structured(value: &Value) -> Value {
    value
        .pointer("/result/structuredContent")
        .cloned()
        .unwrap_or_else(|| panic!("no structuredContent in {value}"))
}

#[tokio::test]
async fn temporary_subscriber_renewal_is_explicit_and_owner_only() {
    let h = spawn_harness(60).await;
    let register = "knock.register_subscriber";
    let renew = "knock.renew_subscriber";
    let args = json!({"label": "short", "backend": "inbox"});
    for ttl in [json!(0), json!(-1), json!(0.5), json!(i64::MAX)] {
        let mut invalid = args.clone();
        invalid["ttl_seconds"] = ttl;
        let (_, v) = h.tool(ALICE, register, invalid).await;
        assert!(
            v.get("error").is_some() || v["result"]["isError"] == true,
            "{v}"
        );
    }
    let mut temporary = args.clone();
    temporary["ttl_seconds"] = json!(120);
    let registered = structured(&h.tool(ALICE, register, temporary).await.1);
    let expiry = registered["created_at"].as_i64().unwrap() + 120;
    assert_eq!(registered["expires_at"], expiry);
    let updated = structured(&h.tool(ALICE, register, args.clone()).await.1);
    assert_eq!(updated["expires_at"], expiry);
    let request = json!({"label": "short", "ttl_seconds": 240});
    for key in [BOB, UNSCOPED] {
        let (_, v) = h.tool(key, renew, request.clone()).await;
        assert!(v.get("error").is_some(), "{v}");
    }
    let renewed = structured(&h.tool(ALICE, renew, request.clone()).await.1);
    assert!(renewed["expires_at"].as_i64().unwrap() >= expiry + 120);
    let by_admin = structured(&h.tool(KNOCK_ADMIN, renew, request.clone()).await.1);
    assert!(by_admin["expires_at"].as_i64().unwrap() >= expiry + 120);
    let (_, v) = h
        .tool(
            ALICE,
            "knock.unregister_subscriber",
            json!({"label": "short"}),
        )
        .await;
    assert_eq!(structured(&v)["removed"], true);
    let (_, v) = h.tool(ALICE, renew, request.clone()).await;
    assert!(v.get("error").is_some(), "{v}");
    let permanent = structured(&h.tool(ALICE, register, args).await.1);
    assert!(permanent["expires_at"].is_null());
    let (_, v) = h.tool(ALICE, renew, request).await;
    assert!(v.get("error").is_some(), "{v}");
}

#[tokio::test]
async fn event_subscriptions_cannot_extend_or_follow_an_expired_label() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    let args = json!({"label":"dot","backend":"mcp-events","ttl_seconds":600});
    let reg = structured(
        &h.tool(ALICE, "knock.register_subscriber", args.clone())
            .await
            .1,
    );
    let mut params = subscribe_params(&hook, WHSEC);
    params["ttlMs"] = Value::Null;
    let (_, v) = h.rpc(ALICE, "events/subscribe", params.clone()).await;
    assert_eq!(
        v["result"]["refreshBefore"],
        stoa::util::iso8601_utc(reg["expires_at"].as_i64().unwrap()),
        "{v}"
    );
    params["ttlMs"] = json!(i64::MAX);
    let (_, capped) = h.rpc(ALICE, "events/subscribe", params.clone()).await;
    assert_eq!(
        capped["result"]["refreshBefore"],
        v["result"]["refreshBefore"]
    );
    let db = rusqlite::Connection::open(h.dir.join("data/stoa.sqlite")).unwrap();
    // Move the persisted deadline into the past without a wall-clock sleep.
    db.execute(
        "UPDATE knock_subscribers SET expires_at=1 WHERE label='dot'",
        [],
    )
    .unwrap();
    let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(challenge_hits(&cb).len(), 1);
    let (_, v) = h
        .tool(SENDER, "knock.send", envelope("dot", "expired"))
        .await;
    assert!(v.get("error").is_some(), "{v}");
    let listed = structured(&h.tool(SENDER, "knock.list_subscribers", json!({})).await.1);
    assert_eq!(listed["subscribers"], json!([]));
    assert_eq!(
        db.query_row("SELECT count(*) FROM knock_events_subscriptions", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let fresh = structured(&h.tool(BOB, "knock.register_subscriber", args).await.1);
    assert_eq!(fresh["label"], "dot");
    let (_, v) = h
        .tool(SENDER, "knock.send", envelope("dot", "expired"))
        .await;
    assert_eq!(structured(&v)["status"], "failed");
    assert!(message_hits(&cb).is_empty());
}

#[tokio::test]
async fn verified_callback_cannot_attach_to_a_reclaimed_label() {
    let h = spawn_harness(60).await;
    let args = json!({"label":"dot","backend":"mcp-events","ttl_seconds":600});
    let _ = structured(
        &h.tool(ALICE, "knock.register_subscriber", args.clone())
            .await
            .1,
    );
    // Hold the challenge open until a different generation exists, with
    // the same label, owner, client and backend. Only its ID differs.
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/hook",
        post({
            let started = started.clone();
            let release = release.clone();
            move |Json(body): Json<Value>| async move {
                started.notify_one();
                release.notified().await;
                Json(json!({"challenge":body["challenge"]}))
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let subscribe = h.rpc(ALICE, "events/subscribe", subscribe_params(&url, WHSEC));
    let reclaim = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        let db = rusqlite::Connection::open(h.dir.join("data/stoa.sqlite")).unwrap();
        db.execute(
            "UPDATE knock_subscribers SET expires_at=1 WHERE label='dot'",
            [],
        )
        .unwrap();
        drop(db);
        let _ = structured(&h.tool(ALICE, "knock.register_subscriber", args).await.1);
        release.notify_one();
    };
    let ((_, v), ()) = tokio::join!(subscribe, reclaim);
    server.abort();
    assert!(v.get("error").is_some(), "{v}");
    let db = rusqlite::Connection::open(h.dir.join("data/stoa.sqlite")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM knock_events_subscriptions", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        std::fs::read_dir(h.dir.join("data/knock-secrets"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn webhook_delivery_dedup_and_guardrails() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // Alice claims the webhook label.
    let (status, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "alice", "backend": "webhook", "endpoint_url": hook,
                   "secret": WHSEC}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["label"], "alice");

    // Bob cannot take Alice's label.
    let (_, v) = h
        .tool(
            BOB,
            "knock.register_subscriber",
            json!({"label": "alice", "backend": "mcp-events"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");

    // Discovery shows label+backend, no endpoint/credential.
    let (_, v) = h.tool(SENDER, "knock.list_subscribers", json!({})).await;
    let subs = structured(&v)["subscribers"].clone();
    assert_eq!(subs[0]["label"], "alice");
    assert!(subs[0].get("endpoint_url").is_none(), "{subs}");
    assert!(subs[0].get("credential_ref").is_none(), "{subs}");

    // Plain knock POST with scoped sender token delivers, signed.
    let (status, v) = h.knock_post(Some(SENDER), envelope("alice", "c1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "delivered");
    assert_eq!(v["duplicate"], false);
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 1);
    let (headers, body) = &hits[0];
    assert_eq!(body["data"]["message"], "work done");
    assert_eq!(body["data"]["reply"]["via"], "stoa");
    let id = headers.get("webhook-id").unwrap().to_str().unwrap();
    let ts: i64 = headers
        .get("webhook-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig = headers.get("webhook-signature").unwrap().to_str().unwrap();
    let expected = stoa::knock::sign(
        &stoa::knock::decode_secret(WHSEC),
        id,
        ts,
        &serde_json::to_vec(body).unwrap(),
    );
    assert_eq!(sig, expected);

    // Duplicate correlation_id delivers once.
    let (status, v) = h.knock_post(Some(SENDER), envelope("alice", "c1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "duplicate");
    assert_eq!(message_hits(&cb).len(), 1);

    // Hop limit, unknown subscriber, unknown/unscoped sender.
    let mut looped = envelope("alice", "c2");
    looped["hop_count"] = json!(99);
    let (status, _) = h.knock_post(Some(SENDER), looped).await;
    assert_eq!(status, 400);
    let (status, _) = h.knock_post(Some(SENDER), envelope("nobody", "c3")).await;
    assert_eq!(status, 404);
    let (status, _) = h
        .knock_post(Some("no-such-key"), envelope("alice", "c4"))
        .await;
    assert_eq!(status, 401);
    let (status, _) = h.knock_post(Some(UNSCOPED), envelope("alice", "c5")).await;
    assert_eq!(status, 403);
    let (status, _) = h.knock_post(None, envelope("alice", "c6")).await;
    assert_eq!(status, 401);

    // knock.send tool path also works; knock-only token cannot reach
    // opencode tools, and tools/list hides other modules.
    let (_, v) = h
        .tool(
            SENDER,
            "knock.send",
            json!({"to": "alice", "from": {"kind": "openbot-agent", "agent_id": "a1"},
                   "reply": {"via": "openbot", "address": "a1"},
                   "correlation_id": "c7", "message": "hi"}),
        )
        .await;
    assert_eq!(structured(&v)["status"], "delivered", "{v}");
    let (status, _) = h.tool(SENDER, "list_servers", json!({})).await;
    assert_eq!(status, 403);
    let (_, v) = h.rpc(SENDER, "tools/list", json!({})).await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"knock.send"), "{names:?}");
    assert!(!names.contains(&"list_servers"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with("openbot.")),
        "{names:?}"
    );
}

#[tokio::test]
async fn mcp_events_cached_discovery_accepts_two_new_labels() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    let (_, v) = h.rpc(ALICE, "events/list", json!({})).await;
    let event = &v["result"]["events"][0];
    assert_eq!(event["name"], "knock.message", "{v}");
    let schema = &event["inputSchema"];
    let pattern = schema["properties"]["label"]["pattern"].as_str().unwrap();
    // Pin the complete shape so a cached enum or another restriction cannot slip through.
    assert_eq!(
        schema,
        &json!({
            "type": "object", "required": ["label"], "additionalProperties": false,
            "properties": {"label": {"type": "string", "pattern": pattern}}
        })
    );
    let allowed = regex_automata::meta::Regex::new(pattern).unwrap();
    for label in ["first.session", "next_Session-2"] {
        let (_, v) = h
            .tool(
                ALICE,
                "knock.register_subscriber",
                json!({"label": label, "backend": "mcp-events"}),
            )
            .await;
        assert_eq!(structured(&v)["label"], label, "{v}");
        let mut params = subscribe_params(&hook, WHSEC);
        params["arguments"] = json!({"label": label});
        assert!(allowed.is_match(params["arguments"]["label"].as_str().unwrap()));
        let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
        let id = v["result"]["id"].as_str().unwrap_or_else(|| panic!("{v}"));
        let (_, receipt) = h.knock_post(Some(SENDER), envelope(label, label)).await;
        assert_eq!(receipt["status"], "delivered", "{receipt}");
        let (headers, body) = last_hit(&cb);
        assert_eq!(headers["x-mcp-subscription-id"], id);
        assert_eq!(body["name"], "knock.message");
        assert_eq!(body["data"]["to"], label);
        assert!(verify_signature(&headers, &body, WHSEC));
    }
    assert_eq!(message_hits(&cb).len(), 2);
}

#[tokio::test]
async fn mcp_events_subscribe_validates_live_label_and_owner_before_challenge() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    for (label, backend) in [("dot", "mcp-events"), ("mail", "inbox")] {
        let (_, result) = h
            .tool(
                ALICE,
                "knock.register_subscriber",
                json!({"label": label, "backend": backend}),
            )
            .await;
        assert_eq!(structured(&result)["label"], label, "{result}");
    }
    register_webhook(&h, ALICE, "hook", &hook, json!({})).await;
    for (key, args, kind) in [
        (ALICE, json!({}), "invalid_params"),
        (ALICE, json!({"label": 7}), "invalid_params"),
        (ALICE, json!({"label": "bad label"}), "invalid_params"),
        (ALICE, json!({"label": "missing"}), "not_found"),
        (ALICE, json!({"label": "mail"}), "invalid_params"),
        (ALICE, json!({"label": "hook"}), "invalid_params"),
        (BOB, json!({"label": "dot"}), "forbidden"),
        (ROOT, json!({"label": "dot"}), "insufficient_scope"),
        (KNOCK_ADMIN, json!({"label": "mail"}), "invalid_params"),
    ] {
        let mut params = subscribe_params(&hook, WHSEC);
        params["arguments"] = args;
        let (_, v) = h.rpc(key, "events/subscribe", params).await;
        assert_eq!(v["error"]["data"]["kind"], kind, "{v}");
    }
    assert!(challenge_hits(&cb).is_empty());
    let (_, v) = h
        .rpc(
            KNOCK_ADMIN,
            "events/subscribe",
            subscribe_params(&hook, WHSEC),
        )
        .await;
    assert!(v["result"]["id"].is_string(), "{v}");
    assert_eq!(challenge_hits(&cb).len(), 1);
}

#[tokio::test]
async fn mcp_events_subscribe_challenge_deliver_and_410() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // initialize advertises top-level capabilities.events = {} (sibling of
    // tools, not under experimental).
    let (_, v) = h
        .rpc(
            ALICE,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}),
        )
        .await;
    assert_eq!(
        v.pointer("/result/capabilities/events"),
        Some(&json!({})),
        "{v}"
    );
    assert!(v.pointer("/result/capabilities/tools").is_some(), "{v}");
    assert!(
        v.pointer("/result/capabilities/experimental/events")
            .is_none(),
        "{v}"
    );

    // PRM advertises knock scopes so OAuth clients can request them.
    let prm: Value = h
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
    let scopes = prm["scopes_supported"].as_array().unwrap();
    for scope in [
        "opencode.use",
        "opencode.admin",
        "knock.send",
        "knock.admin",
    ] {
        assert!(scopes.iter().any(|s| s == scope), "{prm}");
    }

    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "dot", "backend": "mcp-events"}),
        )
        .await;
    assert_eq!(structured(&v)["label"], "dot", "{v}");

    // Bob sees the event type but cannot bind Alice's label.
    let (_, v) = h.rpc(BOB, "events/list", json!({"cursor": null})).await;
    let bob_event = &v["result"]["events"][0];
    assert_eq!(bob_event["name"], "knock.message", "{v}");
    let (_, v) = h
        .rpc(BOB, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    assert!(v.get("error").is_some(), "{v}");

    // Alice discovers knock.message with the verified events/list shape.
    let (_, v) = h.rpc(ALICE, "events/list", json!({"cursor": null})).await;
    let event = &v["result"]["events"][0];
    assert_eq!(event["name"], "knock.message", "{v}");
    assert_eq!(event["delivery"], json!(["webhook"]), "{v}");
    assert_eq!(event, bob_event);
    assert_eq!(event["inputSchema"]["required"], json!(["label"]), "{v}");
    assert_eq!(event["inputSchema"]["additionalProperties"], false, "{v}");
    assert_eq!(
        event["payloadSchema"]["properties"]["message"]["type"], "string",
        "{v}"
    );
    assert_eq!(v["result"]["nextCursor"], Value::Null, "{v}");

    // Strict secret validation and SSRF refusal, before any challenge.
    for bad_secret in ["raw-secret-value", "whsec_!!!not-base64!!!", "whsec_aGk="] {
        let (_, v) = h
            .rpc(
                ALICE,
                "events/subscribe",
                subscribe_params(&hook, bad_secret),
            )
            .await;
        assert!(v.get("error").is_some(), "{bad_secret}: {v}");
    }
    for bad_url in [
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",
        "https://192.168.1.1/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "http://example.com/hook",
    ] {
        let (_, v) = h
            .rpc(ALICE, "events/subscribe", subscribe_params(bad_url, WHSEC))
            .await;
        assert!(v.get("error").is_some(), "{bad_url}: {v}");
    }
    assert_eq!(challenge_hits(&cb).len(), 0);

    // Alice subscribes; challenge is verified by the mock.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    let sub_id = v["result"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no subscription in {v}"))
        .to_string();
    let refresh = v["result"]["refreshBefore"].as_str().unwrap();
    assert!(refresh.ends_with('Z') && refresh.contains('T'), "{v}");
    assert_eq!(v["result"]["cursor"], Value::Null, "{v}");
    assert_eq!(v["result"]["truncated"], false, "{v}");
    let challenges = challenge_hits(&cb);
    assert_eq!(challenges.len(), 1);
    assert_eq!(
        challenges[0].0.get("x-mcp-subscription-id").unwrap(),
        sub_id.as_str()
    );
    assert!(verify_signature(&challenges[0].0, &challenges[0].1, WHSEC));
    // Secret value is not in the DB file.
    let db_bytes = std::fs::read(h.dir.join("data/stoa.sqlite")).unwrap();
    assert!(
        !db_bytes.windows(WHSEC.len()).any(|w| w == WHSEC.as_bytes()),
        "signing secret leaked into sqlite"
    );

    // Idempotent re-subscribe: same deterministic ID, cached verification
    // (no second challenge).
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    assert_eq!(challenge_hits(&cb).len(), 1);

    // Secret rotation: same ID, re-verifies with the new secret.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC2))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    let challenges = challenge_hits(&cb);
    assert_eq!(challenges.len(), 2);
    assert!(verify_signature(&challenges[1].0, &challenges[1].1, WHSEC2));

    // ttlMs: null = no expiry (refreshBefore null); provided = bounded grant.
    let mut params = subscribe_params(&hook, WHSEC2);
    params["ttlMs"] = Value::Null;
    let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    assert_eq!(v["result"]["refreshBefore"], Value::Null, "{v}");
    let mut params = subscribe_params(&hook, WHSEC2);
    params["ttlMs"] = json!(3_600_000);
    let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
    assert!(v["result"]["refreshBefore"].as_str().is_some(), "{v}");

    // Knock to dot arrives as a signed MCP Events delivery, dual-signed
    // during the rotation window (new + previous secret both verify).
    let (status, v) = h.knock_post(Some(SENDER), envelope("dot", "e1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "delivered");
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 1);
    let (headers, body) = &hits[0];
    assert_eq!(body["name"], "knock.message");
    assert_eq!(body["data"]["to"], "dot");
    assert_eq!(body["cursor"], Value::Null);
    assert!(body["timestamp"].as_str().unwrap().ends_with('Z'), "{body}");
    assert_eq!(
        headers.get("webhook-id").unwrap().to_str().unwrap(),
        body["eventId"].as_str().unwrap()
    );
    assert_eq!(
        headers.get("x-mcp-subscription-id").unwrap(),
        sub_id.as_str()
    );
    assert!(verify_signature(headers, body, WHSEC2));
    assert!(verify_signature(headers, body, WHSEC));

    // Bob cannot unsubscribe Alice's subscription; Alice can, idempotently.
    let (_, v) = h
        .rpc(BOB, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert!(v.get("error").is_some(), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "absent unsubscribe is success: {v}");
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e2")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("no active"), "{v}");

    // Re-subscribe, then 410 on delivery: no retry, subscription removed,
    // next knock fails, unsubscribe of the gone subscription still {}.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC2))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    cb.lock().unwrap().message_statuses = vec![410];
    let before = message_hits(&cb).len();
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e3")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(message_hits(&cb).len(), before + 1, "410 must not retry");
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e4")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("no active"), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "{v}");

    // Bad challenge echo: JSON-RPC -32015 with categorized data.reason.
    // (Fresh secret so the verification cache cannot skip the challenge.)
    cb.lock().unwrap().bad_challenge_echo = true;
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC3))
        .await;
    assert_eq!(v["error"]["code"], -32015, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "challenge_failed", "{v}");
}

async fn discover_dot(h: &Harness, key: &str) -> Value {
    let (_, v) = h.tool(key, "knock.list_subscribers", json!({})).await;
    let rows = structured(&v)["subscribers"].clone();
    assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
    assert_eq!(rows[0]["label"], "dot");
    rows[0].clone()
}

#[tokio::test]
async fn delivery_diagnostics_follow_active_subscriptions_and_hide_private_data() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "dot", "backend": "mcp-events"}),
        )
        .await;
    let public = json!({
        "label": "dot", "backend": "mcp-events", "created_at": structured(&v)["created_at"]
    });
    let initial = discover_dot(&h, ALICE).await;
    assert_eq!(initial["active_subscriptions"], 0, "{initial}");
    assert_eq!(initial.get("last_delivery"), Some(&Value::Null));
    assert_eq!(discover_dot(&h, BOB).await, public);

    let subscribe = subscribe_params(&hook, WHSEC);
    let (_, v) = h.rpc(ALICE, "events/subscribe", subscribe.clone()).await;
    let id = v["result"]["id"].as_str().unwrap();
    assert_eq!(discover_dot(&h, ALICE).await["active_subscriptions"], 1);
    assert!(message_hits(&cb).is_empty());
    // Expire only the event subscription. Reading discovery never probes it.
    let db = rusqlite::Connection::open(h.dir.join("data/stoa.sqlite")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE knock_events_subscriptions SET expires_at=0 WHERE id=?1",
            [id]
        )
        .unwrap(),
        1
    );
    assert_eq!(discover_dot(&h, ALICE).await, initial);
    h.rpc(ALICE, "events/subscribe", subscribe.clone()).await;
    h.rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(discover_dot(&h, ALICE).await, initial);
    h.rpc(ALICE, "events/subscribe", subscribe).await;

    h.knock_post(Some(SENDER), envelope("dot", "private-message-id"))
        .await;
    let accepted = discover_dot(&h, ALICE).await;
    assert_eq!(accepted["last_delivery"]["outcome"], "callback_accepted");
    assert!(accepted["last_delivery"]["at"].is_i64());
    assert_eq!(discover_dot(&h, KNOCK_ADMIN).await, accepted);
    assert_eq!(discover_dot(&h, BOB).await, public);

    cb.lock().unwrap().message_statuses = vec![410];
    h.knock_post(Some(SENDER), envelope("dot", "gone")).await;
    let failed = discover_dot(&h, ALICE).await;
    assert_eq!(failed["active_subscriptions"], 0);
    assert_eq!(failed["last_delivery"]["outcome"], "failed");
    assert_eq!(discover_dot(&h, BOB).await, public);
    // Exact field sets exclude raw errors, senders, callback details and payloads.
    for row in [accepted, failed] {
        let mut expected = public.clone();
        expected["active_subscriptions"] = row["active_subscriptions"].clone();
        expected["expires_at"] = Value::Null;
        expected["last_delivery"] = json!({
            "outcome": row["last_delivery"]["outcome"],
            "at": row["last_delivery"]["at"].as_i64().unwrap()
        });
        assert_eq!(row, expected);
    }
    assert_eq!(message_hits(&cb).len(), 2);
    assert_eq!(challenge_hits(&cb).len(), 1);
}

#[tokio::test]
async fn delivery_diagnostics_do_not_ack_inboxes_or_follow_a_reused_name() {
    let h = spawn_harness(60).await;
    let args = json!({"label":"dot","backend":"inbox"});
    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label":"dot","backend":"inbox","ttl_seconds":900}),
        )
        .await;
    let expires = structured(&v)["expires_at"].as_i64().unwrap();
    h.knock_post(Some(SENDER), envelope("dot", "stored")).await;
    let stored = discover_dot(&h, ALICE).await;
    assert_eq!(stored["expires_at"], expires);
    assert!(discover_dot(&h, BOB).await.get("expires_at").is_none());
    assert_eq!(stored["last_delivery"]["outcome"], "inbox_stored");
    assert!(stored.get("active_subscriptions").is_none());
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    assert_eq!(structured(&v)["messages"].as_array().unwrap().len(), 1);
    h.tool(ALICE, "knock.unregister_subscriber", json!({"label":"dot"}))
        .await;
    h.tool(BOB, "knock.register_subscriber", args).await;
    let reclaimed = discover_dot(&h, BOB).await;
    assert_eq!(reclaimed.get("expires_at"), Some(&Value::Null));
    assert_eq!(reclaimed.get("last_delivery"), Some(&Value::Null));
    assert!(discover_dot(&h, ALICE).await.get("last_delivery").is_none());
}

async fn register_webhook(h: &Harness, key: &str, label: &str, hook: &str, extra: Value) -> Value {
    let mut args = json!({"label": label, "backend": "webhook", "endpoint_url": hook});
    for (k, v) in extra.as_object().unwrap() {
        args[k] = v.clone();
    }
    let (status, v) = h.tool(key, "knock.register_subscriber", args).await;
    assert_eq!(status, 200, "{v}");
    assert!(v.get("error").is_none(), "{v}");
    structured(&v)
}

fn last_hit(cb: &Arc<Mutex<Callback>>) -> (HeaderMap, Value) {
    message_hits(cb).pop().expect("a delivery")
}

#[tokio::test]
async fn webhook_secret_generated_per_subscriber_and_shown_once() {
    let h = spawn_harness(60).await;
    let cb_a = Arc::new(Mutex::new(Callback::default()));
    let cb_b = Arc::new(Mutex::new(Callback::default()));
    let hook_a = spawn_callback(cb_a.clone()).await;
    let hook_b = spawn_callback(cb_b.clone()).await;

    // No secret file, no secret argument: one is generated and returned once.
    let ra = register_webhook(&h, ALICE, "sec-a", &hook_a, json!({})).await;
    let rb = register_webhook(&h, BOB, "sec-b", &hook_b, json!({})).await;
    let secret_a = ra["signing_secret"].as_str().expect("generated secret");
    let secret_b = rb["signing_secret"].as_str().expect("generated secret");
    assert!(secret_a.starts_with("whsec_"));
    assert_ne!(secret_a, secret_b);
    assert!(stoa::knock::decode_whsec_secret(secret_a).is_ok());

    // Both subscribers receive the same envelope text, signed with their own secret.
    for label in ["sec-a", "sec-b"] {
        let (status, v) = h
            .knock_post(Some(SENDER), envelope(label, &format!("gen-{label}")))
            .await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["status"], "delivered", "{v}");
    }
    let (ha, ba) = last_hit(&cb_a);
    let (hb, bb) = last_hit(&cb_b);
    assert!(verify_signature(&ha, &ba, secret_a));
    assert!(!verify_signature(&ha, &ba, secret_b));
    assert!(verify_signature(&hb, &bb, secret_b));
    assert!(!verify_signature(&hb, &bb, secret_a));
    assert_ne!(
        ha.get("webhook-signature").unwrap(),
        hb.get("webhook-signature").unwrap()
    );

    // Re-registering (e.g. to change the URL) keeps the secret and does not
    // return it again; neither does any list or inbox tool.
    let again = register_webhook(&h, ALICE, "sec-a", &hook_a, json!({})).await;
    assert!(again.get("signing_secret").is_none(), "{again}");
    let (_, listed) = h.tool(SENDER, "knock.list_subscribers", json!({})).await;
    let (_, inbox) = h.tool(ALICE, "knock.inbox", json!({})).await;
    for text in [listed.to_string(), inbox.to_string(), again.to_string()] {
        assert!(
            !text.contains(secret_a) && !text.contains(secret_b),
            "{text}"
        );
        assert!(!text.contains("signing_secret"), "{text}");
    }
    let (status, v) = h
        .knock_post(Some(SENDER), envelope("sec-a", "gen-after-reregister"))
        .await;
    assert_eq!(
        (status, v["status"].as_str()),
        (200, Some("delivered")),
        "{v}"
    );
    let (ha, ba) = last_hit(&cb_a);
    assert!(verify_signature(&ha, &ba, secret_a));
}

#[tokio::test]
async fn webhook_secret_supplied_by_subscriber_and_rotation_dual_signs() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // Subscriber-supplied secret is used and never echoed.
    let r = register_webhook(&h, ALICE, "supplied", &hook, json!({"secret": WHSEC2})).await;
    assert!(r.get("signing_secret").is_none(), "{r}");
    assert!(!r.to_string().contains(WHSEC2));
    h.knock_post(Some(SENDER), envelope("supplied", "s1")).await;
    let (hd, bd) = last_hit(&cb);
    assert!(verify_signature(&hd, &bd, WHSEC2));

    // Malformed secrets, and secret + rotate_secret together, are refused.
    for bad in [
        json!({"secret": "whsec_short"}),
        json!({"secret": "not-whsec"}),
        json!({"secret": WHSEC2, "rotate_secret": true}),
    ] {
        let mut args = json!({"label": "supplied", "backend": "webhook", "endpoint_url": hook});
        for (k, v) in bad.as_object().unwrap() {
            args[k] = v.clone();
        }
        let (_, v) = h.tool(ALICE, "knock.register_subscriber", args).await;
        assert!(
            v.get("error").is_some() || v["result"]["isError"] == true,
            "{v}"
        );
    }
    // A secret on a non-webhook backend is refused.
    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "box", "backend": "inbox", "secret": WHSEC2}),
        )
        .await;
    assert!(
        v.get("error").is_some() || v["result"]["isError"] == true,
        "{v}"
    );

    // Rotation by a new supplied secret: new and old both sign.
    register_webhook(&h, ALICE, "supplied", &hook, json!({"secret": WHSEC3})).await;
    h.knock_post(Some(SENDER), envelope("supplied", "s2")).await;
    let (hd, bd) = last_hit(&cb);
    assert!(verify_signature(&hd, &bd, WHSEC3));
    assert!(verify_signature(&hd, &bd, WHSEC2));

    // Rotation by minting: a third secret is returned once; WHSEC3 still signs.
    let r = register_webhook(&h, ALICE, "supplied", &hook, json!({"rotate_secret": true})).await;
    let minted = r["signing_secret"].as_str().expect("minted secret");
    assert_ne!(minted, WHSEC3);
    h.knock_post(Some(SENDER), envelope("supplied", "s3")).await;
    let (hd, bd) = last_hit(&cb);
    assert!(verify_signature(&hd, &bd, minted));
    assert!(verify_signature(&hd, &bd, WHSEC3));
}

#[tokio::test]
async fn webhook_retries_with_stable_event_id() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback {
        message_statuses: vec![500, 500],
        ..Default::default()
    }));
    let hook = spawn_callback(cb.clone()).await;
    h.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "hooky", "backend": "webhook", "endpoint_url": hook,
               "secret": WHSEC}),
    )
    .await;
    let (_, v) = h.knock_post(Some(SENDER), envelope("hooky", "r1")).await;
    assert_eq!(v["status"], "delivered", "{v}");
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 3);
    let ids: Vec<&str> = hits
        .iter()
        .map(|(h, _)| h.get("webhook-id").unwrap().to_str().unwrap())
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
}

#[tokio::test]
async fn rate_limit_and_gadget_stub() {
    let h = spawn_harness(2).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    h.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "alice", "backend": "webhook", "endpoint_url": hook,
               "secret": WHSEC}),
    )
    .await;
    for i in 0..2 {
        let (status, _) = h
            .knock_post(Some(SENDER), envelope("alice", &format!("rl{i}")))
            .await;
        assert_eq!(status, 200);
    }
    let (status, v) = h.knock_post(Some(SENDER), envelope("alice", "rl2")).await;
    assert_eq!(status, 429, "{v}");

    // Gadget stub: recorded, honestly not delivered. Credential model is
    // verified now; the stub reason is the unbuilt Noise/Link client.
    let h2 = spawn_harness(60).await;
    h2.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "bob", "backend": "muse-gadget-stub"}),
    )
    .await;
    let (status, v) = h2.knock_post(Some(SENDER), envelope("bob", "g1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "failed");
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains("not implemented"), "{v}");
    assert!(detail.contains("Noise XX"), "{v}");
    assert!(!detail.contains("unverified"), "{v}");
}

#[cfg(feature = "openbot")]
#[tokio::test]
async fn openbot_scope_boundary() {
    let h = spawn_harness(60).await;
    // openbot-only token sees openbot.* and nothing else.
    let (_, v) = h.rpc(OPENBOT, "tools/list", json!({})).await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"openbot.list_hosts"), "{names:?}");
    assert!(names.contains(&"openbot.list_agents"), "{names:?}");
    assert!(!names.contains(&"list_servers"), "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("knock.")), "{names:?}");

    // Scaffold answers not_configured with the catalog, never pretend to work.
    let (_, v) = h.tool(OPENBOT, "openbot.list_hosts", json!({})).await;
    assert!(v.get("error").is_some(), "{v}");
    let text = v.to_string();
    assert!(text.contains("not_configured"), "{v}");
    assert!(text.contains("openbot.send_message"), "{v}");

    // Knock token cannot cross into openbot, openbot token cannot knock.
    let (status, _) = h.tool(SENDER, "openbot.list_hosts", json!({})).await;
    assert_eq!(status, 403);
    let (status, _) = h.knock_post(Some(OPENBOT), envelope("alice", "x1")).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn inbox_backend_stores_and_owner_reads_with_explicit_ack() {
    let h = spawn_harness(60).await;

    // Alice claims an inbox label (no endpoint or credential needed).
    let (status, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "alice-inbox", "backend": "inbox"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["backend"], "inbox");

    // Bob knocks it: delivered means stored.
    let (status, v) = h
        .tool(SENDER, "knock.send", envelope("alice-inbox", "inbox-c1"))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["status"], "delivered");
    assert_eq!(structured(&v)["backend"], "inbox");

    // A duplicate knock (same correlation id) does not double-store.
    let (_, v) = h
        .tool(SENDER, "knock.send", envelope("alice-inbox", "inbox-c1"))
        .await;
    assert_eq!(structured(&v)["duplicate"], true);

    // The owner reads it back; listing alone does not ack.
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    let msgs = structured(&v)["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs}");
    assert_eq!(msgs[0]["label"], "alice-inbox");
    assert_eq!(msgs[0]["envelope"]["message"], "work done");
    assert!(msgs[0]["read_at"].is_null(), "{msgs}");
    let event_id = msgs[0]["event_id"].as_str().unwrap().to_string();
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    assert_eq!(structured(&v)["messages"].as_array().unwrap().len(), 1);

    // Another principal cannot read Alice's label, by name or in bulk.
    let (_, v) = h
        .tool(BOB, "knock.inbox", json!({"label": "alice-inbox"}))
        .await;
    assert!(v.get("error").is_some(), "{v}");
    let (_, v) = h.tool(BOB, "knock.inbox", json!({})).await;
    assert_eq!(structured(&v)["messages"].as_array().unwrap().len(), 0);

    // A foreign ack attempt against Alice's event id changes nothing.
    let (_, v) = h
        .tool(BOB, "knock.inbox", json!({"ack": [event_id.clone()]}))
        .await;
    assert_eq!(structured(&v)["acked"], 0);
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    assert_eq!(structured(&v)["messages"].as_array().unwrap().len(), 1);

    // Explicit ack removes it from the unread view but keeps history.
    let (_, v) = h
        .tool(ALICE, "knock.inbox", json!({"ack": [event_id.clone()]}))
        .await;
    let sc = structured(&v);
    assert_eq!(sc["acked"], 1, "{sc}");
    assert_eq!(sc["messages"].as_array().unwrap().len(), 0);

    // Re-acking the same id is a no-op, not an error.
    let (_, v) = h
        .tool(ALICE, "knock.inbox", json!({"ack": [event_id]}))
        .await;
    assert_eq!(structured(&v)["acked"], 0);
    let (_, v) = h
        .tool(ALICE, "knock.inbox", json!({"include_read": true}))
        .await;
    let msgs = structured(&v)["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    assert!(msgs[0]["read_at"].is_number(), "{msgs}");
}

#[tokio::test]
async fn inbox_knock_between_inbox_labels_lands_only_with_recipient() {
    // Regression pin for the "echo" report (a musex->gemini
    // knock surfacing in the sender's own inbox listing): when BOTH the
    // sender and the recipient own inbox labels, delivery must store
    // the envelope on the recipient's label only, and each owner's
    // listing must show only their own label's mail.
    let h = spawn_harness(60).await;

    for (who, label) in [(ALICE, "alice-inbox"), (BOB, "bob-inbox")] {
        let (status, v) = h
            .tool(
                who,
                "knock.register_subscriber",
                json!({"label": label, "backend": "inbox"}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
    }

    // Alice knocks Bob's inbox label.
    let (status, v) = h
        .tool(ALICE, "knock.send", envelope("bob-inbox", "echo-c1"))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["status"], "delivered");

    // Bob sees exactly the one knock, on his label.
    let (_, v) = h.tool(BOB, "knock.inbox", json!({})).await;
    let msgs = structured(&v)["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs}");
    assert_eq!(msgs[0]["label"], "bob-inbox");
    assert_eq!(msgs[0]["envelope"]["to"], "bob-inbox");

    // The sender's own inbox stays empty: no sender copy, no echo.
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    assert_eq!(
        structured(&v)["messages"].as_array().unwrap().len(),
        0,
        "sender must not see their own outbound knock"
    );
    let (_, v) = h
        .tool(ALICE, "knock.inbox", json!({"include_read": true}))
        .await;
    assert_eq!(structured(&v)["messages"].as_array().unwrap().len(), 0);

    // And the reverse direction is symmetric.
    let (status, v) = h
        .tool(BOB, "knock.send", envelope("alice-inbox", "echo-c2"))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["status"], "delivered");
    let (_, v) = h.tool(ALICE, "knock.inbox", json!({})).await;
    let msgs = structured(&v)["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs}");
    assert_eq!(msgs[0]["label"], "alice-inbox");
    // Bob's unread view still holds only his own inbound knock.
    let (_, v) = h.tool(BOB, "knock.inbox", json!({})).await;
    let msgs = structured(&v)["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs}");
    assert_eq!(msgs[0]["label"], "bob-inbox");
}

#[tokio::test]
async fn callback_ranges_are_admin_state_and_default_strict() {
    let h = spawn_harness(60).await;
    let lan = "http://192.168.1.5:9/hook";
    let register = |label: &'static str| {
        let h = &h;
        async move {
            h.tool(
                ALICE,
                "knock.register_subscriber",
                json!({"label": label, "backend": "webhook", "endpoint_url": lan}),
            )
            .await
        }
    };
    // Default: private http target refused.
    let (_, v) = register("lan").await;
    assert!(v.get("error").is_some(), "{v}");

    // The floor cannot be opened by an admin.
    for bad in [
        "169.254.0.0/16",
        "169.254.169.254",
        "0.0.0.0/0",
        "fe80::/10",
    ] {
        let (_, v) = h
            .tool(ROOT, "admin.add_callback_range", json!({"cidr": bad}))
            .await;
        assert!(
            v.get("error").is_some() || v["result"]["isError"] == true,
            "{bad}: {v}"
        );
    }

    // Allowed range: effective at once, no restart.
    let (_, v) = h
        .tool(
            ROOT,
            "admin.add_callback_range",
            json!({"cidr": "192.168.1.0/24"}),
        )
        .await;
    assert!(
        v.get("error").is_none() && v["result"]["isError"] != true,
        "{v}"
    );
    let (_, v) = register("lan").await;
    assert!(v.get("error").is_none(), "{v}");

    // Disabling it closes the door again.
    h.tool(
        ROOT,
        "admin.set_disabled",
        json!({"kind": "callback_range", "id": "192.168.1.0/24", "disabled": true}),
    )
    .await;
    let (_, v) = register("lan2").await;
    assert!(v.get("error").is_some(), "{v}");
}

// ---------------- webhook secrets never reach the logs ----------------

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

/// Everything the process logs from now on, at the most verbose level.
fn captured_logs() -> &'static LogBuf {
    static LOGS: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let buf = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
        buf
    })
}

#[tokio::test]
async fn webhook_signing_secrets_are_never_logged() {
    let logs = captured_logs();
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // Registration with a generated secret, a supplied one, rotation by a new
    // supplied secret, rotation by minting, and a refused (malformed) secret.
    let generated = register_webhook(&h, ALICE, "log-a", &hook, json!({})).await;
    let generated = generated["signing_secret"].as_str().unwrap().to_string();
    register_webhook(&h, BOB, "log-b", &hook, json!({"secret": WHSEC2})).await;
    register_webhook(&h, BOB, "log-b", &hook, json!({"secret": WHSEC3})).await;
    let minted = register_webhook(&h, BOB, "log-b", &hook, json!({"rotate_secret": true})).await;
    let minted = minted["signing_secret"].as_str().unwrap().to_string();
    let bad = "whsec_not-valid-base64-but-distinctive-0123456789";
    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "log-a", "backend": "webhook", "endpoint_url": hook, "secret": bad}),
        )
        .await;
    assert!(
        v.get("error").is_some() || v["result"]["isError"] == true,
        "{v}"
    );

    // Deliveries: a success, and failing attempts that go through the retry path.
    for (label, id) in [("log-a", "log-ok"), ("log-b", "log-ok-b")] {
        let (status, v) = h.knock_post(Some(SENDER), envelope(label, id)).await;
        assert_eq!(status, 200, "{v}");
    }
    cb.lock().unwrap().message_statuses = vec![500; 8];
    let _ = h
        .knock_post(Some(SENDER), envelope("log-a", "log-fail"))
        .await;

    // At trace level the MCP library (rmcp) echoes every tool result, which
    // for registration includes the one-time secret it returns to the caller.
    // That is the library's own output, so it is excluded here and documented
    // in docs/security.md; everything else, at every level, must be clean.
    let all = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let text = all
        .lines()
        .filter(|l| !(l.contains(" TRACE ") && l.contains("rmcp::")))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!text.is_empty(), "log capture is working");
    for secret in [generated.as_str(), minted.as_str(), WHSEC2, WHSEC3, bad] {
        let body = secret.trim_start_matches("whsec_");
        if let Some(i) = text.find(secret) {
            let start = text[..i].rfind('\n').map_or(0, |n| n + 1);
            let end = text[i..].find('\n').map_or(text.len(), |n| i + n);
            let line = text[start..end].replace(secret, "<SECRET>");
            panic!("secret {secret:.12} found in logs, line: {line:.400}");
        }
        assert!(!text.contains(body), "secret body {body:.8} found in logs");
    }
}

#[tokio::test]
async fn webhook_delivery_does_not_follow_redirects() {
    let h = spawn_harness(60).await;
    // The target would accept the delivery; the callback answers 307 to it.
    let target = Arc::new(Mutex::new(Callback::default()));
    let target_hook = spawn_callback(target.clone()).await;
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = attempts.clone();
    let redirector =
        Router::new().route(
            "/hook",
            post(move || {
                let to = target_hook.clone();
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    (StatusCode::TEMPORARY_REDIRECT, [("location", to)], "moved").into_response()
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, redirector).await.unwrap() });
    register_webhook(
        &h,
        ALICE,
        "redir",
        &format!("http://{addr}/hook"),
        json!({}),
    )
    .await;
    let _ = h
        .knock_post(Some(SENDER), envelope("redir", "redirect-1"))
        .await;
    assert!(
        attempts.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the callback was never called"
    );
    assert!(
        target.lock().unwrap().hits.is_empty(),
        "a redirect was followed to the target"
    );
}
