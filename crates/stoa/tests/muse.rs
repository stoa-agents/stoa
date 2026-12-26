//! Muse module tests (feature `muse`): labelled stubs, the human-only
//! `approvals.answer` scope split, and audit logging. No live Muse
//! account, pairing, credential or approval is ever touched.
#![cfg(feature = "muse")]

mod common;
use common::rand_suffix;
use std::sync::Arc;

use serde_json::{Value, json};

use stoa::config::Config;
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const AGENT: &str = "agent-key-0123456789abcdef0"; // knock.send + muse.chat
const SNEAKY: &str = "sneaky-key-0123456789abcdef"; // + approvals.answer in scope list, no opt-in
const OWNER: &str = "owner-key-0123456789abcdef00"; // approvals.answer + explicit opt-in
const PLAIN: &str = "plain-key-0123456789abcdef00"; // opencode.use only

struct Harness {
    base: String,
    client: reqwest::Client,
    dir: std::path::PathBuf,
    state: Arc<AppState>,
}

async fn spawn_harness() -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-muse-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "agent-srv1", "key_sha256": sha256_hex(AGENT),
         "scopes": ["knock.send", "muse.chat"]},
        {"name": "sneaky-agent", "key_sha256": sha256_hex(SNEAKY),
         "scopes": ["knock.send", "muse.chat", "approvals.answer"]},
        {"name": "owner-client", "key_sha256": sha256_hex(OWNER),
         "scopes": ["approvals.answer"], "approvals_answer": true},
        {"name": "plain", "key_sha256": sha256_hex(PLAIN),
         "scopes": ["opencode.use"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let machines = json!([
        {"client_id": "agent-machine", "secret_sha256": sha256_hex("agent-machine-secret"),
         "scopes": ["muse.chat", "approvals.answer"]},
        {"client_id": "owner-machine", "secret_sha256": sha256_hex("owner-machine-secret"),
         "scopes": ["approvals.answer"], "approvals_answer": true},
    ]);
    std::fs::write(
        dir.join("secrets/machine-clients.json"),
        machines.to_string(),
    )
    .unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        machine_clients_file: Some(dir.join("secrets/machine-clients.json")),
        // Facade on so AS metadata advertises the muse scopes too; the
        // upstream is never contacted in these tests.
        upstream_issuer: Some("https://idp.example.invalid".into()),
        upstream_client_id: Some("stoa".into()),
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
        dir,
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
    async fn machine_token(&self, client_id: &str, secret: &str, scope: Option<&str>) -> Value {
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", secret),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope));
        }
        self.client
            .post(format!("{}/token", self.base))
            .form(&form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn approvals_scope_split_and_labelled_stubs() {
    let h = spawn_harness().await;

    // Metadata advertises the muse scopes under the feature (advertising
    // never grants; entitlement + explicit request decide).
    for path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
    ] {
        let meta: Value = h
            .client
            .get(format!("{}{path}", h.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let scopes = meta["scopes_supported"].as_array().unwrap();
        for scope in ["muse.chat", "approvals.answer"] {
            assert!(scopes.iter().any(|s| s == scope), "{path}: {meta}");
        }
    }

    // Agent (knock.send + muse.chat) sees muse.* but not approvals.answer
    // or opencode tools; the scope does not cross.
    let names = h.tool_names(AGENT).await;
    assert!(names.iter().any(|n| n == "muse.chat"), "{names:?}");
    assert!(names.iter().any(|n| n == "muse.events"), "{names:?}");
    assert!(!names.iter().any(|n| n == "approvals.answer"), "{names:?}");
    assert!(!names.iter().any(|n| n == "list_servers"), "{names:?}");
    if cfg!(feature = "knock") {
        assert!(names.iter().any(|n| n == "knock.send"), "{names:?}");
    }
    let (status, v) = h
        .tool(
            AGENT,
            "approvals.answer",
            json!({"approval_id": "appr_1", "decision": "allow_once"}),
        )
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"], "insufficient_scope", "{v}");

    // A static agent key with approvals.answer merely listed in its
    // scopes (no explicit approvals_answer opt-in) still cannot obtain it.
    let names = h.tool_names(SNEAKY).await;
    assert!(!names.iter().any(|n| n == "approvals.answer"), "{names:?}");
    let (status, _) = h
        .tool(
            SNEAKY,
            "approvals.answer",
            json!({"approval_id": "appr_1", "decision": "deny"}),
        )
        .await;
    assert_eq!(status, 403);

    // opencode.use alone sees neither muse.* nor approvals.answer.
    let names = h.tool_names(PLAIN).await;
    assert!(!names.iter().any(|n| n.starts_with("muse.")), "{names:?}");
    assert!(!names.iter().any(|n| n == "approvals.answer"), "{names:?}");
    let (status, _) = h.tool(PLAIN, "muse.chat", json!({"message": "hi"})).await;
    assert_eq!(status, 403);

    // the owner's client (approvals.answer only) sees exactly that tool
    // plus the general.* tools, which every authenticated participant
    // sees by design; the agent muse.chat scope is distinct and does
    // not flow to him either.
    let names = h.tool_names(OWNER).await;
    assert_eq!(
        names,
        vec![
            "approvals.answer".to_string(),
            "general.guidance".to_string(),
            "general.guidance_history".to_string(),
            "general.guidance_update".to_string()
        ],
        "{names:?}"
    );
    let (status, _) = h.tool(OWNER, "muse.chat", json!({"message": "hi"})).await;
    assert_eq!(status, 403);

    // muse.chat stub: labelled, blocker named, nothing sent.
    let secret_message = "audit-must-not-store-this-message-xyz";
    let (status, v) = h
        .tool(
            AGENT,
            "muse.chat",
            json!({"message": secret_message, "session_id": "ses_42"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let error = &v["error"];
    assert_eq!(error["data"]["kind"], "stub_not_implemented", "{v}");
    assert_eq!(error["data"]["stub"], true, "{v}");
    assert!(
        error["data"]["blocker"]
            .as_str()
            .unwrap()
            .contains("noise_link"),
        "{v}"
    );
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("muse.chat stub"),
        "{v}"
    );
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("no message was sent"),
        "{v}"
    );

    // muse.events stub likewise.
    let (_, v) = h
        .tool(AGENT, "muse.events", json!({"session_id": "ses_42"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "stub_not_implemented", "{v}");
    assert_eq!(v["error"]["data"]["stub"], true, "{v}");

    // Invalid shapes are rejected before the stub (and audited below).
    let (_, v) = h.tool(AGENT, "muse.chat", json!({"message": "  "})).await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    let (_, v) = h
        .tool(
            AGENT,
            "muse.chat",
            json!({"message": "hi", "image": {"media_type": "image/tiff",
                                               "data_base64": "eA=="}}),
        )
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");

    // approvals.answer with the scope: allow_once/deny reach the labelled
    // unverified stub; allow_always is rejected explicitly even with it.
    for decision in ["allow_once", "deny"] {
        let (status, v) = h
            .tool(
                OWNER,
                "approvals.answer",
                json!({"approval_id": "appr_1", "decision": decision}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["error"]["data"]["kind"], "stub_unverified", "{v}");
        assert_eq!(v["error"]["data"]["stub"], true, "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no decision was applied"),
            "{v}"
        );
    }
    let (_, v) = h
        .tool(
            OWNER,
            "approvals.answer",
            json!({"approval_id": "appr_1", "decision": "allow_always"}),
        )
        .await;
    assert_eq!(v["error"]["data"]["kind"], "decision_not_allowed", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("allow_always is never accepted"),
        "{v}"
    );

    // Audit: every attempt above is a row with who/when/what; message
    // text is hashed, never stored (checked in rows and raw DB bytes).
    let rows = h.state.muse.list_audit(100).unwrap();
    let find = |tool: &str, outcome: &str, principal: &str| {
        rows.iter()
            .find(|r| r.tool == tool && r.outcome == outcome && r.principal == principal)
    };
    let agent = "static|static:agent-srv1";
    let owner = "static|static:owner-client";
    let chat_row = find("muse.chat", "stub_not_implemented", agent)
        .unwrap_or_else(|| panic!("no muse.chat audit row in {rows:?}"));
    assert_eq!(chat_row.session_id.as_deref(), Some("ses_42"));
    assert_eq!(chat_row.message_len, Some(secret_message.len() as i64));
    assert_eq!(
        chat_row.message_sha256.as_deref(),
        Some(sha256_hex(secret_message).as_str())
    );
    assert!(chat_row.created_at > 0);
    assert!(
        find("muse.events", "stub_not_implemented", agent).is_some(),
        "{rows:?}"
    );
    assert!(
        find("muse.chat", "invalid_params", agent).is_some(),
        "{rows:?}"
    );
    // Denied agent/sneaky/plain/owner cross-scope attempts are audited too.
    assert!(
        find("approvals.answer", "forbidden", agent).is_some(),
        "{rows:?}"
    );
    assert!(
        find(
            "approvals.answer",
            "forbidden",
            "static|static:sneaky-agent"
        )
        .is_some(),
        "{rows:?}"
    );
    assert!(
        find("muse.chat", "forbidden", "static|static:plain").is_some(),
        "{rows:?}"
    );
    assert!(find("muse.chat", "forbidden", owner).is_some(), "{rows:?}");
    // the owner's stub attempts + allow_always rejection, with decision.
    let stub_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.tool == "approvals.answer" && r.outcome == "stub_unverified")
        .collect();
    assert_eq!(stub_rows.len(), 2, "{rows:?}");
    assert!(
        stub_rows
            .iter()
            .all(|r| r.principal == owner && r.approval_id.as_deref() == Some("appr_1"))
    );
    let rejected = find("approvals.answer", "rejected_allow_always", owner)
        .unwrap_or_else(|| panic!("no allow_always audit row in {rows:?}"));
    assert_eq!(rejected.decision.as_deref(), Some("allow_always"));

    for name in ["stoa.sqlite", "stoa.sqlite-wal"] {
        if let Ok(bytes) = std::fs::read(h.dir.join("data").join(name)) {
            assert!(
                !bytes
                    .windows(secret_message.len())
                    .any(|w| w == secret_message.as_bytes()),
                "message text leaked into {name}"
            );
        }
    }
}

#[tokio::test]
async fn machine_client_approvals_needs_opt_in_and_explicit_request() {
    let h = spawn_harness().await;

    // Agent machine client: approvals.answer in its scope list but no
    // explicit opt-in — requesting it grants only muse.chat.
    let v = h
        .machine_token(
            "agent-machine",
            "agent-machine-secret",
            Some("muse.chat approvals.answer"),
        )
        .await;
    assert_eq!(v["scope"], "muse.chat", "{v}");
    let token = v["access_token"].as_str().unwrap().to_string();
    let (status, _) = h
        .tool(
            &token,
            "approvals.answer",
            json!({"approval_id": "appr_1", "decision": "allow_once"}),
        )
        .await;
    assert_eq!(status, 403);
    let names = h.tool_names(&token).await;
    assert!(!names.iter().any(|n| n == "approvals.answer"), "{names:?}");

    // Opted-in machine client: approvals.answer is not granted by
    // omission (no scope requested) — with no other allowed scope that
    // fails closed as invalid_scope — only on explicit request.
    let v = h
        .machine_token("owner-machine", "owner-machine-secret", None)
        .await;
    assert_eq!(v["error"], "invalid_scope", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
    let v = h
        .machine_token(
            "owner-machine",
            "owner-machine-secret",
            Some("approvals.answer"),
        )
        .await;
    assert_eq!(v["scope"], "approvals.answer", "{v}");
    let token = v["access_token"].as_str().unwrap().to_string();
    let names = h.tool_names(&token).await;
    // approvals.answer plus the scope-free general.* tools, nothing else.
    assert_eq!(
        names,
        vec![
            "approvals.answer".to_string(),
            "general.guidance".to_string(),
            "general.guidance_history".to_string(),
            "general.guidance_update".to_string()
        ],
        "{names:?}"
    );
    let (_, v) = h
        .tool(
            &token,
            "approvals.answer",
            json!({"approval_id": "appr_2", "decision": "deny"}),
        )
        .await;
    assert_eq!(v["error"]["data"]["kind"], "stub_unverified", "{v}");
}
