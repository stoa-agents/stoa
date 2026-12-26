//! The admin UI and runtime module enablement. Each test maps to a claim in
//! docs/security.md.
#![cfg(feature = "knock")]
mod common;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use stoa::config::Config;
use stoa::{AppState, build_router, local_auth};

const ROOT: &str = "root-key-0123456789abcdef"; // stoa.admin only
const AGENT: &str = "agent-key-0123456789abcdef"; // opencode.use
const KNOCKER: &str = "knock-key-0123456789abcdef"; // knock.send
const MODULES: &str = "modules-key-0123456789abcd"; // module admins, not stoa.admin

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Harness {
    base: String,
    client: reqwest::Client,
    dir: PathBuf,
    state: Arc<AppState>,
}

const LOCAL_PASSWORD: &str = "synthetic-admin-password";

async fn spawn() -> Harness {
    spawn_with(|_| {}).await
}

async fn spawn_with(configure: impl FnOnce(&mut Config)) -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-admin-ui-{}", common::rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "root", "key_sha256": sha256_hex(ROOT), "scopes": ["stoa.admin"]},
        {"name": "agent", "key_sha256": sha256_hex(AGENT), "scopes": ["opencode.use"]},
        {"name": "knocker", "key_sha256": sha256_hex(KNOCKER), "scopes": ["knock.send"]},
        {"name": "modules", "key_sha256": sha256_hex(MODULES),
         "scopes": ["opencode.admin", "knock.admin", "openbot.admin", "instabox.admin", "krino.admin"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        auth_disabled: false,
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    configure(&mut config);
    let state = AppState::new(config).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    Harness {
        base,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        dir,
        state,
    }
}

/// A browser session: the cookie and the CSRF token read from a page.
struct Browser {
    cookie: String,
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
    async fn names(&self, key: &str) -> Vec<String> {
        let (_, v) = self.rpc(key, "tools/list", json!({})).await;
        v.pointer("/result/tools")
            .and_then(|t| t.as_array())
            .unwrap_or(&vec![])
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect()
    }

    async fn login_raw(&self, credential: &str, origin: Option<&str>) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!("{}/admin/login", self.base))
            .form(&[("credential", credential)]);
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        req.send().await.unwrap()
    }

    async fn login(&self, credential: &str) -> Browser {
        let resp = self.login_raw(credential, Some(&self.base)).await;
        assert_eq!(resp.status().as_u16(), 303, "sign-in failed");
        browser_of(resp)
    }

    async fn local_login_raw(
        &self,
        username: &str,
        password: &str,
        origin: Option<&str>,
    ) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!("{}/admin/login/local", self.base))
            .form(&[("username", username), ("password", password)]);
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        req.send().await.unwrap()
    }

    /// Create a local account holding exactly `scopes`, with a known password.
    fn add_local_account(&self, username: &str, scopes: &[&str]) {
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let scopes = local_auth::allowed_local_scopes(&scopes).unwrap();
        let hash = local_auth::hash_password(LOCAL_PASSWORD).unwrap();
        assert!(
            self.state
                .db
                .insert_local_account(username, &hash, &scopes, None)
                .unwrap()
        );
    }

    async fn get(&self, b: Option<&Browser>, path: &str) -> (u16, Option<String>, String) {
        let mut req = self.client.get(format!("{}{path}", self.base));
        if let Some(b) = b {
            req = req.header("cookie", &b.cookie);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let loc = resp
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string());
        (status, loc, resp.text().await.unwrap())
    }

    async fn csrf(&self, b: &Browser) -> String {
        let (_, _, html) = self.get(Some(b), "/admin").await;
        hidden(&html, "csrf")
    }

    /// POST /admin/act; returns status, location and body.
    async fn act(
        &self,
        b: &Browser,
        origin: Option<&str>,
        csrf: &str,
        fields: &[(&str, &str)],
    ) -> (u16, Option<String>, String) {
        let mut form: Vec<(&str, &str)> = vec![("csrf", csrf)];
        form.extend_from_slice(fields);
        let mut req = self
            .client
            .post(format!("{}/admin/act", self.base))
            .header("cookie", &b.cookie)
            .form(&form);
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let loc = resp
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string());
        (status, loc, resp.text().await.unwrap())
    }
}

fn browser_of(resp: reqwest::Response) -> Browser {
    let set = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    Browser {
        cookie: set.split(';').next().unwrap().to_string(),
    }
}

fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = html.find(&marker).expect("hidden field") + marker.len();
    html[start..start + html[start..].find('"').unwrap()].to_string()
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn admin_pages_refuse_without_a_session() {
    let h = spawn().await;
    for path in ["/admin", "/admin/registries"] {
        let (status, loc, body) = h.get(None, path).await;
        assert_eq!(status, 303, "{path}");
        assert_eq!(loc.as_deref(), Some("/admin/login"));
        assert!(!body.contains("Static keys"), "{path} leaked content");
    }
    // A forged or stale cookie is no session.
    let forged = Browser {
        cookie: "stoa_admin_session=nope".into(),
    };
    assert_eq!(h.get(Some(&forged), "/admin").await.0, 303);
    // Mutations: no session, no change.
    let (status, ..) = h
        .act(
            &forged,
            Some(&h.base),
            "x",
            &[
                ("action", "set_module"),
                ("name", "knock"),
                ("enabled", "false"),
            ],
        )
        .await;
    assert_eq!(status, 401);
    assert!(
        h.names(KNOCKER)
            .await
            .iter()
            .any(|n| n.starts_with("knock."))
    );
    // A bearer token is not accepted as a session on admin routes.
    let resp = h
        .client
        .get(format!("{}/admin", h.base))
        .header("authorization", format!("Bearer {ROOT}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
}

#[tokio::test]
async fn sign_in_requires_stoa_admin() {
    let h = spawn().await;
    // Wrong scope (every other admin scope included), and unknown credentials.
    for key in [AGENT, KNOCKER, MODULES] {
        let resp = h.login_raw(key, Some(&h.base)).await;
        assert_eq!(resp.status().as_u16(), 403, "{key}");
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "{key} got a session"
        );
    }
    let resp = h.login_raw("not-a-credential", Some(&h.base)).await;
    assert_eq!(resp.status().as_u16(), 401);
    assert!(resp.headers().get("set-cookie").is_none());
    // The admin scope signs in and both pages render.
    let b = h.login(ROOT).await;
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    assert_eq!(h.get(Some(&b), "/admin/registries").await.0, 200);
    // Signing out ends the session.
    let csrf = h.csrf(&b).await;
    let resp = h
        .client
        .post(format!("{}/admin/logout", h.base))
        .header("cookie", &b.cookie)
        .header("origin", &h.base)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    assert_eq!(h.get(Some(&b), "/admin").await.0, 303);
}

#[tokio::test]
async fn admin_forms_preserve_the_browser_origin_on_same_origin_posts() {
    let h = spawn().await;
    let b = h.login(ROOT).await;
    // A browser submits Origin: null under no-referrer, even for a form
    // posting back to the same server. A hand-written Origin masks that.
    for path in ["/admin/login", "/admin", "/admin/registries"] {
        let mut req = h.client.get(format!("{}{path}", h.base));
        if path != "/admin/login" {
            req = req.header("cookie", &b.cookie);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{path}");
        assert_eq!(resp.headers()["referrer-policy"], "same-origin", "{path}");
    }
    // Keep rejecting opaque origins even with a valid cookie and CSRF token.
    let csrf = h.csrf(&b).await;
    let resp = h
        .client
        .post(format!("{}/admin/logout", h.base))
        .header("cookie", &b.cookie)
        .header("origin", "null")
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
}

#[tokio::test]
async fn session_ends_when_its_key_is_disabled() {
    let h = spawn().await;
    let (_, v) = h
        .tool(
            ROOT,
            "admin.create_static_key",
            json!({"name": "second-admin", "scopes": ["stoa.admin"]}),
        )
        .await;
    let key = v
        .pointer("/result/structuredContent/key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let b = h.login(&key).await;
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    h.tool(
        ROOT,
        "admin.set_disabled",
        json!({"kind": "static_key", "id": "second-admin", "disabled": true}),
    )
    .await;
    assert_eq!(
        h.get(Some(&b), "/admin").await.0,
        303,
        "disabled key keeps no session"
    );
}

#[tokio::test]
async fn mutations_need_same_origin_and_the_csrf_token() {
    let h = spawn().await;
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    let off = [
        ("action", "set_module"),
        ("name", "knock"),
        ("enabled", "false"),
    ];
    for (origin, token, label) in [
        (None, csrf.as_str(), "no Origin"),
        (
            Some("https://evil.example"),
            csrf.as_str(),
            "foreign Origin",
        ),
        (Some(h.base.as_str()), "wrong-token", "wrong csrf"),
        (Some(h.base.as_str()), "", "empty csrf"),
    ] {
        let (status, ..) = h.act(&b, origin, token, &off).await;
        assert_eq!(status, 403, "{label}");
        assert!(
            h.names(KNOCKER)
                .await
                .iter()
                .any(|n| n.starts_with("knock.")),
            "{label} changed state"
        );
    }
    // Sign-in is same-origin too: another site cannot sign a browser in.
    for origin in [None, Some("https://evil.example")] {
        let resp = h.login_raw(ROOT, origin).await;
        assert_eq!(resp.status().as_u16(), 403);
        assert!(resp.headers().get("set-cookie").is_none());
    }
    // The real thing works.
    let (status, ..) = h.act(&b, Some(&h.base), &csrf, &off).await;
    assert_eq!(status, 303);
    assert!(
        !h.names(KNOCKER)
            .await
            .iter()
            .any(|n| n.starts_with("knock."))
    );
    // Pages carry no script and load nothing from elsewhere.
    for path in ["/admin", "/admin/registries"] {
        let (_, _, html) = h.get(Some(&b), path).await;
        let lower = html.to_lowercase();
        for bad in [
            "<script", "<link", "<img", "<iframe", " src=", "@import", "url(",
        ] {
            assert!(!lower.contains(bad), "{path} contains {bad}");
        }
    }
}

#[tokio::test]
async fn secrets_are_never_rendered_and_one_time_values_show_once() {
    let h = spawn().await;
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;

    let (status, _, body) = h
        .act(
            &b,
            Some(&h.base),
            &csrf,
            &[
                ("action", "create_static_key"),
                ("name", "ui-made"),
                ("scopes", "opencode.use"),
            ],
        )
        .await;
    assert_eq!(status, 200);
    let key = body
        .split("<code>")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .unwrap()
        .to_string();
    assert!(key.starts_with("stoa_k_"), "{body}");
    assert!(body.contains("only its hash is kept"));
    assert!(!h.names(&key).await.is_empty(), "the shown key works");

    let (status, _, body) = h
        .act(
            &b,
            Some(&h.base),
            &csrf,
            &[("action", "create_machine_client"), ("name", "ui-client")],
        )
        .await;
    assert_eq!(status, 200);
    let secret = body
        .split("<code>")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .unwrap()
        .to_string();
    assert!(secret.starts_with("stoa_s_"));

    // Afterwards neither value, nor any hash or the sign-in credential, appears.
    for path in ["/admin", "/admin/registries"] {
        let (_, _, html) = h.get(Some(&b), path).await;
        for (what, forbidden) in [
            ("new key", key.clone()),
            ("new key hash", sha256_hex(&key)),
            ("machine secret", secret.clone()),
            ("machine secret hash", sha256_hex(&secret)),
            ("root key", ROOT.to_string()),
            ("root key hash", sha256_hex(ROOT)),
        ] {
            assert!(!html.contains(&forbidden), "{path} renders the {what}");
        }
    }
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(html.contains("ui-made") && html.contains("ui-client"));

    // A duplicate is refused and reveals nothing.
    let (status, loc, body) = h
        .act(
            &b,
            Some(&h.base),
            &csrf,
            &[("action", "create_static_key"), ("name", "ui-made")],
        )
        .await;
    assert_eq!((status, loc.as_deref()), (303, Some("/admin/registries")));
    assert!(!body.contains("stoa_k_"));
}

#[tokio::test]
async fn ui_changes_use_the_registry_paths_of_the_admin_tools() {
    let h = spawn().await;
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    let post = |fields: Vec<(&'static str, &'static str)>| {
        let (h, b, csrf) = (&h, &b, csrf.clone());
        async move { h.act(b, Some(&h.base), &csrf, &fields).await }
    };
    post(vec![
        ("action", "add_redirect_pattern"),
        ("value", "https://app.example.test/cb"),
    ])
    .await;
    post(vec![
        ("action", "add_callback_range"),
        ("value", "192.168.7.0/24"),
    ])
    .await;
    // Validation is the tools' validation: floor ranges are refused.
    post(vec![
        ("action", "add_callback_range"),
        ("value", "169.254.0.0/16"),
    ])
    .await;
    post(vec![
        ("action", "set_setting"),
        ("name", "openbot_api_url"),
        ("value", "https://api.example.test"),
    ])
    .await;
    let (_, v) = h
        .tool(ROOT, "admin.list", json!({"kind": "callback_range"}))
        .await;
    let ids: Vec<_> = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["192.168.7.0/24"]);
    let (_, v) = h.tool(ROOT, "admin.list_settings", json!({})).await;
    assert!(v.to_string().contains("https://api.example.test"));
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(html.contains("https://app.example.test/cb") && html.contains("192.168.7.0/24"));
    // Disable and delete work, and the flash reports a refusal.
    post(vec![
        ("action", "set_disabled"),
        ("kind", "callback_range"),
        ("id", "192.168.7.0/24"),
        ("disabled", "true"),
    ])
    .await;
    post(vec![
        ("action", "delete"),
        ("kind", "redirect_pattern"),
        ("id", "https://app.example.test/cb"),
    ])
    .await;
    let (_, v) = h
        .tool(ROOT, "admin.list", json!({"kind": "callback_range"}))
        .await;
    assert_eq!(
        v["result"]["structuredContent"]["items"][0]["disabled"],
        json!(true)
    );
    post(vec![("action", "bogus")]).await;
    let (_, _, html) = h.get(Some(&b), "/admin").await;
    assert!(html.contains("Refused: "), "{html}");
}

#[tokio::test]
async fn the_last_admin_credential_cannot_be_disabled_or_deleted() {
    let h = spawn().await;
    // Through the tools.
    for (tool, args) in [
        (
            "admin.set_disabled",
            json!({"kind": "static_key", "id": "root", "disabled": true}),
        ),
        ("admin.delete", json!({"kind": "static_key", "id": "root"})),
    ] {
        let (_, v) = h.tool(ROOT, tool, args).await;
        assert!(
            v.to_string().contains("last active credential"),
            "{tool}: {v}"
        );
    }
    // Through the UI (same code).
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    h.act(
        &b,
        Some(&h.base),
        &csrf,
        &[("action", "delete"), ("kind", "static_key"), ("id", "root")],
    )
    .await;
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(html.contains("last active credential"), "{html}");
    assert_eq!(
        h.tool(ROOT, "admin.list", json!({"kind": "static_key"}))
            .await
            .0,
        200
    );
    // With a second admin key the first may go; the second then cannot.
    let (_, v) = h
        .tool(
            ROOT,
            "admin.create_static_key",
            json!({"name": "backup", "scopes": ["stoa.admin"]}),
        )
        .await;
    let backup = v["result"]["structuredContent"]["key"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, v) = h
        .tool(
            ROOT,
            "admin.set_disabled",
            json!({"kind": "static_key", "id": "root", "disabled": true}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let (_, v) = h
        .tool(
            &backup,
            "admin.delete",
            json!({"kind": "static_key", "id": "backup"}),
        )
        .await;
    assert!(v.to_string().contains("last active credential"), "{v}");
}

#[tokio::test]
async fn disabling_a_module_hides_and_refuses_its_tools_immediately() {
    let h = spawn().await;
    let has_knock = |names: &[String]| names.iter().any(|n| n.starts_with("knock."));
    assert!(has_knock(&h.names(KNOCKER).await));
    assert!(h.names(AGENT).await.iter().any(|n| n == "list_servers"));
    let (_, v) = h.tool(KNOCKER, "knock.list_subscribers", json!({})).await;
    assert!(v.get("error").is_none(), "baseline call works: {v}");

    // Not by anyone without stoa.admin.
    for key in [AGENT, MODULES] {
        let (status, _) = h
            .tool(
                key,
                "admin.set_module",
                json!({"name": "knock", "enabled": false}),
            )
            .await;
        assert_eq!(status, 403, "{key}");
    }
    assert!(has_knock(&h.names(KNOCKER).await));

    // Via the tool: discovery and call time change with no restart.
    let (_, v) = h
        .tool(
            ROOT,
            "admin.set_module",
            json!({"name": "knock", "enabled": false}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    assert!(!has_knock(&h.names(KNOCKER).await));
    assert!(
        h.names(AGENT).await.iter().any(|n| n == "list_servers"),
        "other modules unaffected"
    );
    let (_, v) = h.tool(KNOCKER, "knock.list_subscribers", json!({})).await;
    assert!(v.to_string().contains("module_disabled"), "{v}");
    let (_, v) = h.tool(ROOT, "admin.list_modules", json!({})).await;
    assert!(
        v.to_string().contains("\"enabled\":false") || v.to_string().contains("\"enabled\": false")
    );

    // Via the UI: the same state, switched back on.
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    let (_, _, html) = h.get(Some(&b), "/admin").await;
    assert!(html.contains("disabled"));
    h.act(
        &b,
        Some(&h.base),
        &csrf,
        &[
            ("action", "set_module"),
            ("name", "knock"),
            ("enabled", "true"),
        ],
    )
    .await;
    assert!(has_knock(&h.names(KNOCKER).await));
    let (_, v) = h.tool(KNOCKER, "knock.list_subscribers", json!({})).await;
    assert!(v.get("error").is_none(), "{v}");

    // Unknown modules and core names are refused.
    for name in ["admin", "general", "nope"] {
        let (_, v) = h
            .tool(
                ROOT,
                "admin.set_module",
                json!({"name": name, "enabled": false}),
            )
            .await;
        assert!(v.get("error").is_some(), "{name}: {v}");
    }
}

#[tokio::test]
async fn disabling_every_module_never_removes_admin_access() {
    let h = spawn().await;
    let (_, v) = h.tool(ROOT, "admin.list_modules", json!({})).await;
    let modules: Vec<String> = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap().to_string())
        .collect();
    assert!(modules.len() > 1);
    for m in &modules {
        let (_, v) = h
            .tool(
                ROOT,
                "admin.set_module",
                json!({"name": m, "enabled": false}),
            )
            .await;
        assert!(v.get("error").is_none(), "{m}: {v}");
    }
    // Admin tools, guidance and the UI are still there.
    let names = h.names(ROOT).await;
    assert!(names.iter().any(|n| n == "admin.set_module"), "{names:?}");
    assert!(names.iter().any(|n| n == "general.guidance"));
    let (_, v) = h.tool(AGENT, "general.guidance", json!({})).await;
    assert!(v.get("error").is_none(), "{v}");
    let b = h.login(ROOT).await;
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    // And one command turns a module back on.
    let (_, v) = h
        .tool(
            ROOT,
            "admin.set_module",
            json!({"name": modules[0], "enabled": true}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
}

#[tokio::test]
async fn module_state_survives_a_restart() {
    let h = spawn().await;
    h.tool(
        ROOT,
        "admin.set_module",
        json!({"name": "knock", "enabled": false}),
    )
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = Config {
        data_dir: h.dir.join("data"),
        secrets_dir: Some(h.dir.join("secrets")),
        static_keys_file: Some(h.dir.join("secrets/static-keys.json")),
        base_url: base.clone(),
        auth_disabled: false,
        allowed_hosts: vec!["127.0.0.1".into()],
        ..Config::default()
    };
    // Same database, new process state.
    let router = build_router(AppState::new(config).unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let h2 = Harness {
        base,
        client: reqwest::Client::new(),
        dir: h.dir.join("unused"),
        state: h.state.clone(),
    };
    assert!(
        !h2.names(KNOCKER)
            .await
            .iter()
            .any(|n| n.starts_with("knock."))
    );
}

#[tokio::test]
async fn local_admin_signs_in_without_a_token() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let (_, _, login) = h.get(None, "/admin/login").await;
    assert!(login.contains("action=\"/admin/login/local\""), "{login}");
    let b = browser_of(
        h.local_login_raw("ada", LOCAL_PASSWORD, Some(&h.base))
            .await,
    );
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    assert_eq!(h.get(Some(&b), "/admin/registries").await.0, 200);
    // Changes go through the same paths as with an admin key.
    let csrf = h.csrf(&b).await;
    let (status, ..) = h
        .act(
            &b,
            Some(&h.base),
            &csrf,
            &[
                ("action", "add_redirect_pattern"),
                ("value", "https://app.example.test/cb"),
            ],
        )
        .await;
    assert_eq!(status, 303);
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(html.contains("https://app.example.test/cb"));
}

#[tokio::test]
async fn local_admin_sign_in_rejects_what_it_should() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    h.add_local_account("grace", &["opencode.use"]);
    h.add_local_account("linus", &["stoa.admin"]);
    assert!(h.state.db.set_local_disabled("linus", true).unwrap());
    for (user, password, origin, want) in [
        ("ada", "wrong-password", Some(h.base.as_str()), 401),
        ("nobody", LOCAL_PASSWORD, Some(h.base.as_str()), 401),
        ("linus", LOCAL_PASSWORD, Some(h.base.as_str()), 401),
        ("grace", LOCAL_PASSWORD, Some(h.base.as_str()), 403),
        ("ada", LOCAL_PASSWORD, None, 403),
        ("ada", LOCAL_PASSWORD, Some("https://evil.example"), 403),
    ] {
        let resp = h.local_login_raw(user, password, origin).await;
        assert_eq!(resp.status().as_u16(), want, "{user} with {origin:?}");
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "{user} with {origin:?} got a session"
        );
    }
    // Local sign-in is off unless the server enables it.
    let off = spawn().await;
    let (_, _, login) = off.get(None, "/admin/login").await;
    assert!(!login.contains("/admin/login/local"));
    let resp = off
        .local_login_raw("ada", LOCAL_PASSWORD, Some(&off.base))
        .await;
    assert_eq!(resp.status().as_u16(), 404);
    assert!(resp.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn local_admin_sign_in_is_rate_limited() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let mut limited = false;
    for _ in 0..20 {
        let resp = h
            .local_login_raw("ada", "wrong-password", Some(&h.base))
            .await;
        if resp.status().as_u16() == 429 {
            limited = true;
            break;
        }
    }
    assert!(limited, "failed sign-ins were never limited");
    // While limited, even the right password gets no session.
    let resp = h
        .local_login_raw("ada", LOCAL_PASSWORD, Some(&h.base))
        .await;
    assert_eq!(resp.status().as_u16(), 429);
    assert!(resp.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn local_admin_session_ends_when_the_account_loses_access() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    type Change = fn(&stoa::db::Db, &str);
    let changes: [(&str, Change); 3] = [
        ("disabled", |db, user| {
            assert!(db.set_local_disabled(user, true).unwrap());
        }),
        ("expired", |db, user| {
            assert!(db.set_local_expiry(user, Some(1)).unwrap());
        }),
        ("reset", |db, user| {
            assert!(db.bump_local_token_version(user).unwrap());
        }),
    ];
    for (i, (what, change)) in changes.into_iter().enumerate() {
        let user = format!("user{i}");
        h.add_local_account(&user, &["stoa.admin"]);
        let b = browser_of(
            h.local_login_raw(&user, LOCAL_PASSWORD, Some(&h.base))
                .await,
        );
        assert_eq!(h.get(Some(&b), "/admin").await.0, 200, "{what}: before");
        change(&h.state.db, &user);
        // The next request ends the session: neither page renders.
        assert_eq!(h.get(Some(&b), "/admin").await.0, 303, "{what}: after");
        assert_eq!(
            h.get(Some(&b), "/admin/registries").await.0,
            303,
            "{what}: after"
        );
    }
}

// ---------- built-in admin client (sign-in through Stoa's own /authorize) ----------

const ADMIN_UI_CLIENT: &str = "stoa-admin-ui";
const ADMIN_VERIFIER: &str = "synthetic-admin-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";

/// A query parameter of an absolute URL, decoded.
fn url_param(url: &str, name: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("{name} missing in {url}"))
}

fn url_with(base: &str, path: &str, params: &[(&str, &str)]) -> String {
    let mut u = reqwest::Url::parse(&format!("{base}{path}")).unwrap();
    u.query_pairs_mut().extend_pairs(params.iter().copied());
    u.to_string()
}

/// The `name=value` pair of a Set-Cookie header with that name.
fn set_cookie_pair(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .and_then(|v| v.split(';').next())
        .map(String::from)
}

fn location(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("location")
        .expect("location")
        .to_str()
        .unwrap()
        .to_string()
}

fn has_session_cookie(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.starts_with("stoa_admin_session=") && !v.starts_with("stoa_admin_session=;"))
}

impl Harness {
    /// Start the built-in sign-in in one browser: its flow cookie and the
    /// `/authorize` URL it is sent to.
    async fn admin_start(&self) -> (String, String) {
        let resp = self
            .client
            .get(format!("{}/admin/oauth/start", self.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 303);
        let flow = set_cookie_pair(&resp, "stoa_admin_flow").expect("flow cookie");
        (flow, location(&resp))
    }

    /// Submit the local-account form that `/authorize` served for `url`.
    async fn authorize_local(
        &self,
        url: &str,
        username: &str,
        password: &str,
        origin: Option<&str>,
        decision: &str,
    ) -> reqwest::Response {
        let page = self.client.get(url).send().await.unwrap();
        assert_eq!(page.status().as_u16(), 200, "{url}");
        let html = page.text().await.unwrap();
        let (pending, csrf) = (hidden(&html, "pending_id"), hidden(&html, "csrf"));
        let mut req = self
            .client
            .post(format!("{}/authorize/login", self.base))
            .form(&[
                ("pending_id", pending.as_str()),
                ("csrf", csrf.as_str()),
                ("username", username),
                ("password", password),
                ("decision", decision),
            ]);
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        req.send().await.unwrap()
    }

    /// The `/authorize` URL of a built-in admin client request with PKCE.
    fn admin_authorize_url(&self, verifier: &str) -> String {
        let challenge = stoa::util::sha256_b64url(verifier);
        url_with(
            &self.base,
            "/authorize",
            &[
                ("response_type", "code"),
                ("client_id", ADMIN_UI_CLIENT),
                ("redirect_uri", &format!("{}/admin/callback", self.base)),
                ("state", "synthetic-state"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("scope", "stoa.admin"),
            ],
        )
    }

    /// Complete the authorization for a local account and return the code.
    async fn admin_code(&self, username: &str, verifier: &str) -> String {
        let url = self.admin_authorize_url(verifier);
        let resp = self
            .authorize_local(&url, username, LOCAL_PASSWORD, Some(&self.base), "approve")
            .await;
        assert_eq!(resp.status().as_u16(), 303);
        let loc = location(&resp);
        assert!(
            loc.starts_with(&format!("{}/admin/callback?", self.base)),
            "{loc}"
        );
        url_param(&loc, "code")
    }

    /// POST /token as the built-in client.
    async fn admin_token(&self, code: &str, verifier: &str, redirect: &str) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/token", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("client_id", ADMIN_UI_CLIENT),
                ("redirect_uri", redirect),
            ])
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(json!({})))
    }
}

#[tokio::test]
async fn builtin_client_signs_a_local_admin_in_through_the_authorization_flow() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let (_, _, login) = h.get(None, "/admin/login").await;
    assert!(login.contains("action=\"/admin/oauth/start\""), "{login}");

    let (flow, authorize) = h.admin_start().await;
    assert!(
        authorize.starts_with(&format!("{}/authorize?", h.base)),
        "{authorize}"
    );
    assert_eq!(url_param(&authorize, "client_id"), ADMIN_UI_CLIENT);
    assert_eq!(url_param(&authorize, "scope"), "stoa.admin");
    assert_eq!(url_param(&authorize, "code_challenge_method"), "S256");
    assert_eq!(
        url_param(&authorize, "redirect_uri"),
        format!("{}/admin/callback", h.base)
    );

    // The credential form is same-origin only: no code without the Origin.
    let resp = h
        .authorize_local(&authorize, "ada", LOCAL_PASSWORD, None, "approve")
        .await;
    assert_eq!(resp.status().as_u16(), 403);
    let resp = h
        .authorize_local(&authorize, "ada", LOCAL_PASSWORD, Some(&h.base), "approve")
        .await;
    assert_eq!(resp.status().as_u16(), 303);
    let callback = location(&resp);
    assert!(
        callback.starts_with(&format!("{}/admin/callback?", h.base)),
        "{callback}"
    );
    assert!(
        !url_param(&callback, "state").is_empty(),
        "the state is echoed back"
    );

    // The browser that started the flow completes it.
    let resp = h
        .client
        .get(&callback)
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    assert_eq!(location(&resp), "/admin");
    let cleared = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.to_str().unwrap().starts_with("stoa_admin_flow=;"));
    assert!(cleared, "the flow cookie is cleared on completion");
    let b = browser_of(resp);
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    assert_eq!(h.get(Some(&b), "/admin/registries").await.0, 200);
    // Changes need the session's CSRF token, like every other sign-in.
    let csrf = h.csrf(&b).await;
    let (status, ..) = h
        .act(
            &b,
            Some(&h.base),
            &csrf,
            &[
                ("action", "add_redirect_pattern"),
                ("value", "https://app.example.test/cb"),
            ],
        )
        .await;
    assert_eq!(status, 303);
}

#[tokio::test]
async fn builtin_admin_sign_in_rejects_bad_state_wrong_browser_and_replayed_callbacks() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let (flow_a, authorize_a) = h.admin_start().await;
    let (flow_b, _) = h.admin_start().await;
    let resp = h
        .authorize_local(
            &authorize_a,
            "ada",
            LOCAL_PASSWORD,
            Some(&h.base),
            "approve",
        )
        .await;
    let callback_a = location(&resp);

    // A state this server never issued: refused, even from the right browser.
    let forged = format!(
        "{}/admin/callback?code=synthetic-code&state=never-issued",
        h.base
    );
    let resp = h
        .client
        .get(&forged)
        .header("cookie", &flow_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert!(!has_session_cookie(&resp));

    // Flow A's callback from browser B (another flow's cookie): refused.
    let resp = h
        .client
        .get(&callback_a)
        .header("cookie", &flow_b)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert!(!has_session_cookie(&resp));

    // The attempt used up the flow: the same callback is refused even from A.
    let resp = h
        .client
        .get(&callback_a)
        .header("cookie", &flow_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert!(!has_session_cookie(&resp));
    let (status, _, _) = h.get(None, "/admin").await;
    assert_eq!(status, 303, "no session was started");
}

#[tokio::test]
async fn builtin_client_codes_are_single_use_and_pkce_and_redirect_bound() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let redirect = format!("{}/admin/callback", h.base);

    let code = h.admin_code("ada", ADMIN_VERIFIER).await;
    let (status, body) = h
        .admin_token(
            &code,
            "synthetic-wrong-verifier-0123456789abcdefghijklmnop",
            &redirect,
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    let code = h.admin_code("ada", ADMIN_VERIFIER).await;
    let (status, body) = h
        .admin_token(&code, ADMIN_VERIFIER, &format!("{}/elsewhere", h.base))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    let code = h.admin_code("ada", ADMIN_VERIFIER).await;
    let (status, body) = h.admin_token(&code, ADMIN_VERIFIER, &redirect).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "stoa.admin");
    assert!(
        body.get("refresh_token").is_none(),
        "the admin UI gets no refresh token"
    );
    let access = body["access_token"].as_str().unwrap();
    // The token starts the UI session only: it is not a bearer for /mcp.
    assert!(
        h.names(access).await.is_empty(),
        "the admin UI token must not work as an MCP bearer"
    );

    // A used code is refused.
    let (status, body) = h.admin_token(&code, ADMIN_VERIFIER, &redirect).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

#[tokio::test]
async fn only_the_builtin_admin_client_can_be_granted_stoa_admin() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    h.add_local_account("grace", &["opencode.use"]);

    // A dynamically registered client redirected to the admin callback itself.
    let reg = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({
            "redirect_uris": [format!("{}/admin/callback", h.base)],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status().as_u16(), 201);
    let dynamic: Value = reg.json().await.unwrap();
    let dynamic_id = dynamic["client_id"].as_str().unwrap();
    let challenge = stoa::util::sha256_b64url(ADMIN_VERIFIER);
    let url = url_with(
        &h.base,
        "/authorize",
        &[
            ("response_type", "code"),
            ("client_id", dynamic_id),
            ("redirect_uri", &format!("{}/admin/callback", h.base)),
            ("state", "synthetic-state"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("scope", "stoa.admin"),
        ],
    );
    let resp = h
        .authorize_local(&url, "ada", LOCAL_PASSWORD, Some(&h.base), "approve")
        .await;
    let loc = location(&resp);
    assert!(
        loc.contains("error=access_denied") && !loc.contains("code="),
        "{loc}"
    );

    // The same account through the built-in client, with the wrong account type.
    let (flow, authorize) = h.admin_start().await;
    let resp = h
        .authorize_local(
            &authorize,
            "grace",
            LOCAL_PASSWORD,
            Some(&h.base),
            "approve",
        )
        .await;
    let callback = location(&resp);
    assert!(
        callback.contains("error=access_denied") && !callback.contains("code="),
        "{callback}"
    );
    let resp = h
        .client
        .get(&callback)
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    assert!(!has_session_cookie(&resp));

    // A denied consent starts no session either.
    let (flow, authorize) = h.admin_start().await;
    let resp = h
        .authorize_local(&authorize, "ada", LOCAL_PASSWORD, Some(&h.base), "deny")
        .await;
    let callback = location(&resp);
    assert!(callback.contains("error=access_denied"), "{callback}");
    let resp = h
        .client
        .get(&callback)
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    assert!(!has_session_cookie(&resp));
}

#[tokio::test]
async fn builtin_admin_session_ends_when_the_account_is_disabled() {
    let h = spawn_with(|c| c.local_auth_enabled = true).await;
    h.add_local_account("ada", &["stoa.admin"]);
    let (flow, authorize) = h.admin_start().await;
    let resp = h
        .authorize_local(&authorize, "ada", LOCAL_PASSWORD, Some(&h.base), "approve")
        .await;
    let resp = h
        .client
        .get(location(&resp))
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    let b = browser_of(resp);
    assert_eq!(h.get(Some(&b), "/admin").await.0, 200);
    assert!(h.state.db.set_local_disabled("ada", true).unwrap());
    // The next request ends the session, as for any local-account sign-in.
    assert_eq!(h.get(Some(&b), "/admin").await.0, 303);
    assert_eq!(h.get(Some(&b), "/admin/registries").await.0, 303);
}

/// Whether the scope checkbox for `scope` in the participant `id` form is checked.
fn checkbox_checked(html: &str, id: &str, scope: &str) -> bool {
    // Only the form inside one <details> block: the row's other buttons also
    // carry the id, and they come before the block.
    let form = html
        .split("<details>")
        .skip(1)
        .map(|block| block.split("</form>").next().unwrap_or_default())
        .find(|form| form.contains(&format!("name=\"id\" value=\"{id}\"")))
        .unwrap_or_else(|| panic!("no scope form for {id}"));
    let at = form
        .find(&format!("name=\"scopes\" value=\"{scope}\""))
        .unwrap_or_else(|| panic!("no checkbox for {scope}"));
    let tag = &form[at..at + form[at..].find('>').unwrap()];
    tag.contains(" checked")
}

impl Harness {
    /// POST /admin/scopes with the checkboxes `scopes`.
    async fn set_scopes_form(
        &self,
        b: &Browser,
        origin: Option<&str>,
        csrf: &str,
        kind: &str,
        id: &str,
        scopes: &[&str],
    ) -> (u16, Option<String>) {
        let mut form: Vec<(&str, &str)> = vec![("csrf", csrf), ("kind", kind), ("id", id)];
        form.extend(scopes.iter().map(|s| ("scopes", *s)));
        let mut req = self
            .client
            .post(format!("{}/admin/scopes", self.base))
            .header("cookie", &b.cookie)
            .form(&form);
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let loc = resp
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string());
        (status, loc)
    }

    async fn scopes_of(&self, id: &str) -> Vec<String> {
        let (_, v) = self
            .tool(ROOT, "admin.list", json!({"kind": "static_key"}))
            .await;
        v["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap()["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    }
}

#[tokio::test]
async fn scope_form_renders_the_current_scopes_as_checkboxes() {
    let h = spawn().await;
    h.tool(
        ROOT,
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use", "general.edit"]}),
    )
    .await;
    let b = h.login(ROOT).await;
    let (status, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert_eq!(status, 200);
    assert!(checkbox_checked(&html, "helper", "general.edit"));
    assert!(checkbox_checked(&html, "helper", "opencode.use"));
    assert!(!checkbox_checked(&html, "helper", "knock.send"));
    // approvals.answer is never offered as a checkbox.
    assert!(!html.contains("value=\"approvals.answer\""));
    // Each checkbox carries its description from the scope docs.
    assert!(html.contains("general.edit") && html.contains("house rules"));
}

#[tokio::test]
async fn scope_form_post_with_csrf_changes_the_scopes_and_shows_the_result() {
    let h = spawn().await;
    h.tool(
        ROOT,
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    let (status, loc) = h
        .set_scopes_form(
            &b,
            Some(&h.base),
            &csrf,
            "static_key",
            "helper",
            &["opencode.use", "general.edit"],
        )
        .await;
    assert_eq!(status, 303);
    assert_eq!(loc.as_deref(), Some("/admin/registries"));
    assert_eq!(
        h.scopes_of("helper").await,
        ["opencode.use", "general.edit"]
    );
    // The form now shows the new state, and the flash reports the save.
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(checkbox_checked(&html, "helper", "general.edit"));
    assert!(html.contains("helper scopes saved"), "{html}");

    // An invalid list is refused on the page and changes nothing.
    h.set_scopes_form(
        &b,
        Some(&h.base),
        &csrf,
        "static_key",
        "helper",
        &["opencode.use", "approvals.answer"],
    )
    .await;
    let (_, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert!(
        html.contains("Refused: invalid request: approvals.answer"),
        "{html}"
    );
    assert_eq!(
        h.scopes_of("helper").await,
        ["opencode.use", "general.edit"]
    );
}

#[tokio::test]
async fn scope_form_post_needs_the_csrf_token_and_a_same_origin_request() {
    let h = spawn().await;
    h.tool(
        ROOT,
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    let b = h.login(ROOT).await;
    let csrf = h.csrf(&b).await;
    for (origin, token, label) in [
        (None, csrf.as_str(), "no Origin"),
        (
            Some("https://evil.example"),
            csrf.as_str(),
            "foreign Origin",
        ),
        (Some(h.base.as_str()), "wrong-token", "wrong csrf"),
        (Some(h.base.as_str()), "", "empty csrf"),
    ] {
        let (status, _) = h
            .set_scopes_form(&b, origin, token, "static_key", "helper", &["general.edit"])
            .await;
        assert_eq!(status, 403, "{label}");
        assert_eq!(h.scopes_of("helper").await, ["opencode.use"], "{label}");
    }
    // Without a session the form is refused too.
    let anon = Browser {
        cookie: "stoa_admin_session=none".into(),
    };
    let (status, _) = h
        .set_scopes_form(
            &anon,
            Some(&h.base),
            &csrf,
            "static_key",
            "helper",
            &["general.edit"],
        )
        .await;
    assert_eq!(status, 401);
    assert_eq!(h.scopes_of("helper").await, ["opencode.use"]);
}

#[tokio::test]
async fn scope_form_refuses_a_session_whose_credential_lost_stoa_admin() {
    let h = spawn().await;
    h.tool(
        ROOT,
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    // A key without stoa.admin cannot sign in at all.
    let resp = h.login_raw(AGENT, Some(&h.base)).await;
    assert_eq!(resp.status().as_u16(), 403);
    assert!(resp.headers().get("set-cookie").is_none());

    // A second admin key signs in; ROOT then takes stoa.admin away from it.
    let (_, v) = h
        .tool(
            ROOT,
            "admin.create_static_key",
            json!({"name": "second", "scopes": ["stoa.admin"]}),
        )
        .await;
    let second = v["result"]["structuredContent"]["key"]
        .as_str()
        .unwrap()
        .to_string();
    let b = h.login(&second).await;
    let csrf = h.csrf(&b).await;
    let (_, v) = h
        .tool(
            ROOT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "second", "scopes": ["opencode.use"]}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");

    // The session ends on its next request, and its form changes nothing.
    let (status, loc, _) = h.get(Some(&b), "/admin/registries").await;
    assert_eq!(status, 303);
    assert_eq!(loc.as_deref(), Some("/admin/login"));
    let (status, _) = h
        .set_scopes_form(
            &b,
            Some(&h.base),
            &csrf,
            "static_key",
            "helper",
            &["general.edit"],
        )
        .await;
    assert_eq!(status, 401);
    assert_eq!(h.scopes_of("helper").await, ["opencode.use"]);
}

#[tokio::test]
async fn scope_form_escapes_participant_names_and_keeps_an_approvals_opt_in() {
    let h = spawn().await;
    // Names reach the database through seed files, which are not validated like
    // the tools' names, so a hostile one must still render inert.
    let hostile = r#"x"><script>alert(1)</script>"#;
    let conn = rusqlite::Connection::open(h.dir.join("data/stoa.sqlite")).unwrap();
    for (name, scopes, opt) in [
        (hostile, r#"["opencode.use"]"#, 0),
        ("owner", r#"["opencode.use","approvals.answer"]"#, 1),
    ] {
        conn.execute(
            "INSERT INTO static_keys(name,key_sha256,scopes,approvals_answer,disabled,created_at,updated_at) \
             VALUES(?1,?2,?3,?4,0,1,1)",
            rusqlite::params![name, sha256_hex(name), scopes, opt],
        )
        .unwrap();
    }
    let b = h.login(ROOT).await;
    let (status, _, html) = h.get(Some(&b), "/admin/registries").await;
    assert_eq!(status, 200);
    assert!(!html.contains("<script>alert(1)"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(1)"));

    // Saving the form of a holder leaves approvals.answer in place.
    assert!(html.contains("cannot be granted or removed here"));
    let csrf = h.csrf(&b).await;
    let (status, _) = h
        .set_scopes_form(
            &b,
            Some(&h.base),
            &csrf,
            "static_key",
            "owner",
            &["general.edit"],
        )
        .await;
    assert_eq!(status, 303);
    assert_eq!(
        h.scopes_of("owner").await,
        ["general.edit", "approvals.answer"]
    );
}
