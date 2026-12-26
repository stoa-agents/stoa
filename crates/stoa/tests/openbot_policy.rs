//! OpenBot operations policy as database state: admin tools change the
//! grants, and the next tools/list reflects them with no restart.

#![cfg(feature = "openbot")]

mod common;
use common::rand_suffix;

use serde_json::{Value, json};
use stoa::config::Config;
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const ADMIN: &str = "ops-admin-key-0123456789abcdef";
const OPENBOT: &str = "openbot-key-0123456789abcdef";

struct Harness {
    base: String,
    client: reqwest::Client,
}

async fn spawn_harness() -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-obpolicy-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "ops-admin", "key_sha256": sha256_hex(ADMIN), "scopes": ["stoa.admin"]},
        {"name": "openbotter", "key_sha256": sha256_hex(OPENBOT), "scopes": ["openbot"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        knock_rate_per_min: 600,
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
    }
}

impl Harness {
    async fn rpc(&self, key: &str, method: &str, params: Value) -> Value {
        let text = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {key}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        serde_json::from_str(&text).unwrap_or(json!({"raw": text}))
    }

    async fn call(&self, key: &str, name: &str, args: Value) -> Value {
        self.rpc(key, "tools/call", json!({"name": name, "arguments": args}))
            .await
    }

    /// Names of the tools this key sees, as tools/list reports them.
    async fn visible_tools(&self, key: &str) -> Vec<String> {
        let resp = self.rpc(key, "tools/list", json!({})).await;
        resp["result"]["tools"]
            .as_array()
            .map(|tools| {
                tools
                    .iter()
                    .filter_map(|t| t["name"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn structured(resp: &Value) -> Value {
    resp["result"]["structuredContent"].clone()
}

fn is_refused(resp: &Value) -> bool {
    resp.get("error").is_some() || resp["result"]["isError"] == json!(true)
}

#[tokio::test]
async fn admin_grant_shows_operations_tools_on_next_tools_list_without_restart() {
    let h = spawn_harness().await;
    let fingerprint = "e".repeat(64);
    let pinned = h
        .call(
            ADMIN,
            "admin.set_openbot_host",
            json!({"host_id": "ubuntu7", "fingerprint": fingerprint}),
        )
        .await;
    assert!(!is_refused(&pinned), "pin refused: {pinned}");

    let before = h.visible_tools(OPENBOT).await;
    assert!(
        !before.contains(&"openbot.get_host_status".to_string()),
        "no grant yet, so no operations tool"
    );

    let granted = h
        .call(
            ADMIN,
            "admin.set_openbot_grant",
            json!({"host_id": "ubuntu7", "client_id": "*", "operations": {"inspect": true}}),
        )
        .await;
    assert!(!is_refused(&granted), "grant refused: {granted}");
    assert_eq!(structured(&granted)["granted"], json!(true));

    let after = h.visible_tools(OPENBOT).await;
    assert!(after.contains(&"openbot.get_host_status".to_string()));
    assert!(after.len() > before.len());

    // Revoking takes effect on the very next tools/list too.
    let revoked = h
        .call(
            ADMIN,
            "admin.set_openbot_grant",
            json!({"host_id": "ubuntu7", "client_id": "*"}),
        )
        .await;
    assert!(!is_refused(&revoked), "revoke refused: {revoked}");
    assert!(
        !h.visible_tools(OPENBOT)
            .await
            .contains(&"openbot.get_host_status".to_string())
    );

    // Every change is audited with who and when.
    let listed = structured(&h.call(ADMIN, "admin.list_openbot_policy", json!({})).await);
    let audit = listed["audit"].as_array().unwrap();
    assert_eq!(audit[0]["action"], "revoke");
    assert_eq!(audit[1]["action"], "grant");
    assert!(audit[1]["actor"].as_str().unwrap().contains("ops-admin"));
    assert!(audit[1]["at"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn openbot_scope_alone_cannot_change_the_policy() {
    let h = spawn_harness().await;
    let resp = h
        .call(
            OPENBOT,
            "admin.set_openbot_host",
            json!({"host_id": "ubuntu7", "fingerprint": "e".repeat(64)}),
        )
        .await;
    assert!(is_refused(&resp), "non-admin pin must be refused: {resp}");
    let listed = h
        .call(OPENBOT, "admin.list_openbot_policy", json!({}))
        .await;
    assert!(
        is_refused(&listed),
        "non-admin listing must be refused: {listed}"
    );
}
