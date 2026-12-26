//! Loopback-only synthetic fixture tests for opt-in local username/password
//! sign-in. No real accounts, credentials, grants, or external systems.

mod common;
use common::rand_suffix;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use serde_json::{Value, json};

use stoa::config::Config;
use stoa::db::Db;
use stoa::{AppState, build_router, local_auth};

const PASSWORD: &str = "synthetic-fixture-password";
const NEW_PASSWORD: &str = "synthetic-fixture-password-v2";
const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const VERIFIER: &str = "synthetic-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";

struct LocalHarness {
    base: String,
    config_base: String,
    client: reqwest::Client,
    state: Arc<AppState>,
}

async fn spawn_local(configure: impl FnOnce(&mut Config, &Path)) -> LocalHarness {
    let dir = std::env::temp_dir().join(format!("stoa-local-auth-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let actual_base = format!("http://{addr}");
    let mut config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        base_url: actual_base.clone(),
        resource_url: format!("{actual_base}/mcp"),
        auth_disabled: false,
        local_auth_enabled: true,
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into(), "::1".into()],
        ..Config::default()
    };
    configure(&mut config, &dir);
    let config_base = config.base_url.clone();
    let state = AppState::new(config).unwrap();
    state
        .db
        .insert_client(&stoa::db::OAuthClient {
            client_id: "test-client".into(),
            client_name: Some("Synthetic Test Client".into()),
            redirect_uris: vec![REDIRECT_URI.into()],
            token_endpoint_auth_method: "none".into(),
            secret_sha256: None,
        })
        .unwrap();
    let router: Router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    LocalHarness {
        base: actual_base,
        config_base,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        state,
    }
}

impl LocalHarness {
    fn add_account(&self, username: &str, scopes: &[&str]) {
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let scopes = if scopes.is_empty() {
            local_auth::allowed_local_scopes(&[]).unwrap()
        } else {
            local_auth::allowed_local_scopes(&scopes).unwrap()
        };
        let hash = local_auth::hash_password(PASSWORD).unwrap();
        assert!(
            self.state
                .db
                .insert_local_account(username, &hash, &scopes, None)
                .unwrap()
        );
    }

    async fn start_authorize(&self, scope: Option<&str>) -> (String, String, String) {
        let challenge = stoa::util::sha256_b64url(VERIFIER);
        let mut req = self.client.get(format!("{}/authorize", self.base)).query(&[
            ("response_type", "code"),
            ("client_id", "test-client"),
            ("redirect_uri", REDIRECT_URI),
            ("state", "synthetic-state"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        if let Some(scope) = scope {
            req = req.query(&[("scope", scope)]);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let html = resp.text().await.unwrap();
        let pending_id = extract_hidden(&html, "pending_id");
        let csrf = extract_hidden(&html, "csrf");
        (pending_id, csrf, html)
    }

    async fn post_login(
        &self,
        pending_id: &str,
        csrf: &str,
        username: &str,
        password: &str,
        origin: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!("{}/authorize/login", self.base))
            .form(&[
                ("pending_id", pending_id),
                ("csrf", csrf),
                ("username", username),
                ("password", password),
                ("decision", "approve"),
            ]);
        if let Some(origin) = origin {
            req = req.header("origin", origin);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        req.send().await.unwrap()
    }

    async fn login_code(
        &self,
        username: &str,
        password: &str,
        scope: Option<&str>,
    ) -> (u16, String) {
        let (pending_id, csrf, _) = self.start_authorize(scope).await;
        let resp = self
            .post_login(
                &pending_id,
                &csrf,
                username,
                password,
                Some(&self.config_base),
                &[],
            )
            .await;
        let status = resp.status().as_u16();
        let loc = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        (status, loc)
    }

    async fn exchange_code(&self, code: &str) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/token", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", "test-client"),
                ("code_verifier", VERIFIER),
            ])
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.json().await.unwrap_or(json!({}));
        (status, body)
    }

    async fn full_login(
        &self,
        username: &str,
        password: &str,
        scope: Option<&str>,
    ) -> (u16, Value, String) {
        let (_status, loc) = self.login_code(username, password, scope).await;
        let code = code_from_location(&loc).expect("redirect should carry code");
        let (tok_status, body) = self.exchange_code(&code).await;
        (tok_status, body, code)
    }

    async fn refresh(&self, refresh_token: &str) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/token", self.base))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", "test-client"),
            ])
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.json().await.unwrap_or(json!({}));
        (status, body)
    }

    async fn mcp_status(&self, token: &str) -> u16 {
        let resp = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {token}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
            .send()
            .await
            .unwrap();
        resp.status().as_u16()
    }
}

fn extract_hidden(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {name} in {html}"))
        + needle.len();
    let rest = &html[start..];
    let end = rest.find('"').unwrap();
    rest[..end].to_string()
}

fn code_from_location(loc: &str) -> Option<String> {
    let url = url::Url::parse(loc).ok()?;
    url.query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
}

fn redaction_guard(text: &str, password: &str) {
    assert!(!text.contains(password), "password leaked in output");
    assert!(!text.contains("$argon2"), "password hash leaked in output");
}

#[tokio::test]
async fn local_login_code_pkce_flow_and_redaction() {
    let h = spawn_local(|_, _| {}).await;
    h.add_account("alice", &[]);

    // DCR remains intact with a local-only facade.
    let reg = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({
            "redirect_uris": ["http://127.0.0.1:9999/registered-cb"],
            "client_name": "Synthetic Dynamic Client"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status().as_u16(), 201);

    let (pending_id, csrf, html) = h.start_authorize(Some("opencode.use")).await;
    assert!(html.contains("<title>Sign in to Stoa</title>"));
    assert!(html.contains("<h1>Sign in to Stoa</h1>"));
    assert!(html.contains("method=\"post\""), "{html}");
    assert!(html.contains("action=\"/authorize/login\""), "{html}");
    assert!(html.contains("type=\"password\""), "{html}");
    assert!(!html.contains(PASSWORD), "{html}");
    redaction_guard(&html, PASSWORD);

    // GET on the login endpoint (including password in query) is rejected.
    let get_resp = h
        .client
        .get(format!(
            "{}/authorize/login?pending_id={pending_id}&csrf={csrf}&username=alice&password={PASSWORD}",
            h.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status().as_u16(), 405);

    let resp = h
        .post_login(
            &pending_id,
            &csrf,
            "alice",
            PASSWORD,
            Some(&h.config_base),
            &[],
        )
        .await;
    assert_eq!(resp.status().as_u16(), 303, "login should redirect");
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let loc = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    redaction_guard(&loc, PASSWORD);
    assert!(loc.starts_with(REDIRECT_URI), "{loc}");
    let code = code_from_location(&loc).expect("code in redirect");
    let parsed = url::Url::parse(&loc).unwrap();
    assert!(
        parsed
            .query_pairs()
            .any(|(k, v)| k == "state" && v == "synthetic-state")
    );
    // Single-use pending auth was consumed.
    let replay = h
        .post_login(
            &pending_id,
            &csrf,
            "alice",
            PASSWORD,
            Some(&h.config_base),
            &[],
        )
        .await;
    assert_eq!(replay.status().as_u16(), 400);

    let (status, body) = h.exchange_code(&code).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "opencode.use");
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh = body["refresh_token"].as_str().unwrap().to_string();
    redaction_guard(&body.to_string(), PASSWORD);

    // Local access token reaches /mcp with only its allowed scope.
    assert_eq!(h.mcp_status(&access).await, 200);
    // Approvals/muse/knock surfaces are not reachable without scope.
    let admin_call = h
        .client
        .post(format!("{}/mcp", h.base))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {access}"))
        .json(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "add_server", "arguments": {"name": "x", "url": "http://127.0.0.1:1"}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_call.status().as_u16(), 403);

    // Refresh rotation still works and returns a local-bound access token.
    let (rstatus, rbody) = h.refresh(&refresh).await;
    assert_eq!(rstatus, 200, "{rbody}");
    assert_eq!(rbody["scope"], "opencode.use");
    // Presented refresh token is revoked after rotation.
    let (reuse_status, _) = h.refresh(&refresh).await;
    assert_eq!(reuse_status, 400);
}

#[tokio::test]
async fn local_unknown_and_wrong_password_are_generic() {
    let h = spawn_local(|_, _| {}).await;
    h.add_account("bob", &[]);

    let (pid1, csrf1, _) = h.start_authorize(Some("opencode.use")).await;
    let wrong = h
        .post_login(
            &pid1,
            &csrf1,
            "bob",
            "wrong-password-value",
            Some(&h.config_base),
            &[],
        )
        .await;
    let wrong_status = wrong.status().as_u16();
    let wrong_body = wrong.text().await.unwrap();
    redaction_guard(&wrong_body, "wrong-password-value");
    assert_eq!(wrong_status, 401);

    let (pid2, csrf2, _) = h.start_authorize(Some("opencode.use")).await;
    let unknown = h
        .post_login(
            &pid2,
            &csrf2,
            "nobody",
            "wrong-password-value",
            Some(&h.config_base),
            &[],
        )
        .await;
    let unknown_status = unknown.status().as_u16();
    let unknown_body = unknown.text().await.unwrap();
    assert_eq!(unknown_status, wrong_status);
    assert_eq!(unknown_body, wrong_body);
    assert!(!unknown_body.contains("bob"));
    assert!(!unknown_body.contains("nobody"));
}

#[tokio::test]
async fn local_login_rate_limit_is_bounded() {
    let h = spawn_local(|cfg, _| {
        cfg.local_auth_max_attempts = 2;
        cfg.local_auth_window_secs = 60;
        cfg.trusted_proxies = vec!["127.0.0.0/8".into()];
    })
    .await;
    h.add_account("carol", &[]);
    // The peer is a configured trusted proxy, so the direct-loopback plaintext
    // exception is unavailable; exercise the accepted proxy HTTPS path.
    let https_origin = h.config_base.replacen("http://", "https://", 1);
    let proxy_headers = [
        ("x-forwarded-for", "127.0.0.1"),
        ("x-forwarded-proto", "https"),
    ];
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    for _ in 0..2 {
        let resp = h
            .post_login(
                &pid,
                &csrf,
                "carol",
                "wrong-password",
                Some(&https_origin),
                &proxy_headers,
            )
            .await;
        assert_eq!(resp.status().as_u16(), 401);
    }
    let limited = h
        .post_login(
            &pid,
            &csrf,
            "carol",
            PASSWORD,
            Some(&https_origin),
            &proxy_headers,
        )
        .await;
    assert_eq!(limited.status().as_u16(), 429);
    assert!(limited.headers().contains_key("retry-after"));
    redaction_guard(&limited.text().await.unwrap(), PASSWORD);
    // Aggregate per-IP bound (4x the per-identity bound): cycling distinct
    // usernames from the same client IP reaches the shared IP bound.
    let (pid2, csrf2, _) = h.start_authorize(Some("opencode.use")).await;
    let other = h
        .post_login(
            &pid2,
            &csrf2,
            "dave",
            "wrong-password",
            Some(&https_origin),
            &proxy_headers,
        )
        .await;
    assert_eq!(other.status().as_u16(), 401);
    for i in 0..5 {
        let user = format!("ip-cycle-{i}");
        let attempt = h
            .post_login(
                &pid2,
                &csrf2,
                &user,
                "wrong-password",
                Some(&https_origin),
                &proxy_headers,
            )
            .await;
        assert_eq!(attempt.status().as_u16(), 401);
    }
    let aggregate_limited = h
        .post_login(
            &pid2,
            &csrf2,
            "z-user",
            "wrong-password",
            Some(&https_origin),
            &proxy_headers,
        )
        .await;
    assert_eq!(aggregate_limited.status().as_u16(), 429);
    // A distinct trusted client IP has an independent bound (via the
    // supported trusted-proxy HTTPS path; proxied plaintext is refused).
    let other_ip = h
        .post_login(
            &pid2,
            &csrf2,
            "dave",
            "wrong-password",
            Some(&https_origin),
            &[
                ("x-forwarded-for", "127.0.0.2"),
                ("x-forwarded-proto", "https"),
            ],
        )
        .await;
    assert_eq!(other_ip.status().as_u16(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_login_concurrent_burst_reserves_atomically() {
    let h = spawn_local(|cfg, _| {
        cfg.local_auth_max_attempts = 4;
        cfg.local_auth_window_secs = 60;
    })
    .await;
    h.add_account("burst-user", &[]);
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let client = h.client.clone();
        let base = h.base.clone();
        let pid = pid.clone();
        let csrf = csrf.clone();
        let origin = h.config_base.clone();
        tasks.push(tokio::spawn(async move {
            let resp = client
                .post(format!("{base}/authorize/login"))
                .header("origin", origin)
                .form(&[
                    ("pending_id", pid.as_str()),
                    ("csrf", csrf.as_str()),
                    ("username", "burst-user"),
                    ("password", "wrong-password-burst"),
                    ("decision", "approve"),
                ])
                .send()
                .await
                .unwrap();
            resp.status().as_u16()
        }));
    }
    let mut got_401 = 0;
    let mut got_429 = 0;
    for task in tasks {
        match task.await.unwrap() {
            401 => got_401 += 1,
            429 => got_429 += 1,
            other => panic!("unexpected concurrent login status {other}"),
        }
    }
    assert_eq!(got_401, 4);
    assert_eq!(got_429, 12);
}

#[tokio::test]
async fn local_login_csrf_origin_and_transport_guards() {
    let h = spawn_local(|_, _| {}).await;
    h.add_account("erin", &[]);

    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    // Wrong CSRF.
    let bad_csrf = h
        .post_login(
            &pid,
            "wrong-csrf",
            "erin",
            PASSWORD,
            Some(&h.config_base),
            &[],
        )
        .await;
    assert_eq!(bad_csrf.status().as_u16(), 400);
    // Missing/wrong Origin.
    let bad_origin = h
        .post_login(
            &pid,
            &csrf,
            "erin",
            PASSWORD,
            Some("http://evil.invalid"),
            &[],
        )
        .await;
    assert_eq!(bad_origin.status().as_u16(), 403);
    let no_origin = h.post_login(&pid, &csrf, "erin", PASSWORD, None, &[]).await;
    assert_eq!(no_origin.status().as_u16(), 403);
    // Untrusted peer sending forwarded headers is rejected.
    let untrusted_forwarded = h
        .post_login(
            &pid,
            &csrf,
            "erin",
            PASSWORD,
            Some(&h.config_base),
            &[("x-forwarded-proto", "https")],
        )
        .await;
    assert_eq!(untrusted_forwarded.status().as_u16(), 403);
    redaction_guard(&untrusted_forwarded.text().await.unwrap(), PASSWORD);

    // Non-loopback HTTP base_url requires HTTPS.
    let h_public = spawn_local(|cfg, _| {
        cfg.base_url = "http://stoa.example.com".into();
        cfg.resource_url = "http://stoa.example.com/mcp".into();
    })
    .await;
    h_public.add_account("erin", &[]);
    let (pid, csrf, _) = h_public.start_authorize(Some("opencode.use")).await;
    let plain = h_public
        .post_login(
            &pid,
            &csrf,
            "erin",
            PASSWORD,
            Some("http://stoa.example.com"),
            &[],
        )
        .await;
    assert_eq!(plain.status().as_u16(), 403);
    let body = plain.text().await.unwrap();
    assert!(body.contains("https_required"), "{body}");

    // Trusted proxy with https forwarded proto is accepted.
    let h_proxy = spawn_local(|cfg, _| {
        cfg.base_url = "http://stoa.example.com".into();
        cfg.resource_url = "http://stoa.example.com/mcp".into();
        cfg.trusted_proxies = vec!["127.0.0.0/8".into()];
    })
    .await;
    h_proxy.add_account("frank", &[]);
    let (pid, csrf, _) = h_proxy.start_authorize(Some("opencode.use")).await;
    let via_proxy = h_proxy
        .post_login(
            &pid,
            &csrf,
            "frank",
            PASSWORD,
            Some("https://stoa.example.com"),
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-for", "203.0.113.7"),
            ],
        )
        .await;
    assert_eq!(via_proxy.status().as_u16(), 303);
    redaction_guard(
        via_proxy
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        PASSWORD,
    );
}

#[tokio::test]
async fn local_scope_intersection_no_implicit_admin_or_approvals() {
    let h = spawn_local(|_, _| {}).await;
    h.add_account("grace", &[]); // default opencode.use
    h.add_account("admin-user", &["opencode.use", "opencode.admin"]);

    // Use-only account requesting admin + approvals gets only use.
    let (status, body, _) = h
        .full_login(
            "grace",
            PASSWORD,
            Some("opencode.use opencode.admin approvals.answer muse.chat knockout"),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "opencode.use");

    // No scope requested grants use only (never admin even if account could).
    let (status, body, _) = h.full_login("admin-user", PASSWORD, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "opencode.use");

    // Explicit request + explicit admin grant works.
    let (status, body, _) = h
        .full_login("admin-user", PASSWORD, Some("opencode.admin"))
        .await;
    assert_eq!(status, 200, "{body}");
    let scope = body["scope"].as_str().unwrap();
    assert!(
        scope.split_whitespace().any(|s| s == "opencode.admin"),
        "{scope}"
    );
    assert!(
        scope.split_whitespace().any(|s| s == "opencode.use"),
        "{scope}"
    );
    assert!(!scope.contains("approvals.answer"), "{scope}");

    // Defensive: approvals.answer stored directly is never granted.
    let weird = local_auth::hash_password(PASSWORD).unwrap();
    assert!(
        h.state
            .db
            .insert_local_account(
                "weird",
                &weird,
                &[
                    "opencode.use".to_string(),
                    "approvals.answer".to_string(),
                    "opencode.admin".to_string(),
                ],
                None
            )
            .unwrap()
    );
    let (status, loc) = h
        .login_code("weird", PASSWORD, Some("approvals.answer"))
        .await;
    assert_eq!(status, 303);
    assert!(loc.contains("error=access_denied"), "{loc}");

    // stoa.admin may be stored on an account (admin UI sign-in) but OAuth
    // never grants it, requested or not, and the token cannot call admin tools.
    h.add_account("ui-admin", &["opencode.use", "stoa.admin"]);
    let (status, loc) = h.login_code("ui-admin", PASSWORD, Some("stoa.admin")).await;
    assert_eq!(status, 303);
    assert!(loc.contains("error=access_denied"), "{loc}");
    for scope in [None, Some("opencode.use stoa.admin")] {
        let (status, body, _) = h.full_login("ui-admin", PASSWORD, scope).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["scope"], "opencode.use", "{scope:?}");
        let access = body["access_token"].as_str().unwrap();
        let call = h
            .client
            .post(format!("{}/mcp", h.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {access}"))
            .json(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "admin.create_static_key", "arguments": {"name": "x", "scopes": ["opencode.use"]}}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(call.status().as_u16(), 403, "{scope:?}");
    }

    // CLI scope validation rejects approvals.answer.
    assert!(local_auth::allowed_local_scopes(&["approvals.answer".into()]).is_err());
}

#[tokio::test]
async fn local_disable_expiry_reset_and_version_bump_invalidate_immediately() {
    let h = spawn_local(|_, _| {}).await;

    // --- disable ---
    h.add_account("heidi", &[]);
    let (status, body, _) = h.full_login("heidi", PASSWORD, Some("opencode.use")).await;
    assert_eq!(status, 200, "{body}");
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh = body["refresh_token"].as_str().unwrap().to_string();
    // Unused authorization code issued before disable.
    let (_, unused_loc) = h.login_code("heidi", PASSWORD, Some("opencode.use")).await;
    let unused_code = code_from_location(&unused_loc).unwrap();
    assert_eq!(h.mcp_status(&access).await, 200);

    assert!(h.state.db.set_local_disabled("heidi", true).unwrap());
    assert_eq!(h.mcp_status(&access).await, 401);
    let (rs, rbody) = h.refresh(&refresh).await;
    assert_eq!(rs, 400);
    assert_eq!(rbody["error"], "invalid_grant");
    let (cs, cbody) = h.exchange_code(&unused_code).await;
    assert_eq!(cs, 400);
    assert_eq!(cbody["error"], "invalid_grant");
    // Disabled account cannot sign in.
    let (ls, loc) = h.login_code("heidi", PASSWORD, Some("opencode.use")).await;
    assert_eq!(ls, 401, "{loc}");

    // Re-enable does not resurrect old tokens (version was bumped).
    assert!(h.state.db.set_local_disabled("heidi", false).unwrap());
    assert_eq!(h.mcp_status(&access).await, 401);
    let (rs, _) = h.refresh(&refresh).await;
    assert_eq!(rs, 400);

    // --- expiry ---
    h.add_account("ivan", &[]);
    let (status, body, _) = h.full_login("ivan", PASSWORD, Some("opencode.use")).await;
    assert_eq!(status, 200, "{body}");
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh = body["refresh_token"].as_str().unwrap().to_string();
    assert!(
        h.state
            .db
            .set_local_expiry("ivan", Some(stoa::util::now_secs() - 10))
            .unwrap()
    );
    assert_eq!(h.mcp_status(&access).await, 401);
    let (rs, rbody) = h.refresh(&refresh).await;
    assert_eq!(rs, 400);
    assert_eq!(rbody["error"], "invalid_grant");
    let (ls, _) = h.login_code("ivan", PASSWORD, Some("opencode.use")).await;
    assert_eq!(ls, 401);

    // --- password reset ---
    h.add_account("judy", &[]);
    let (status, body, _) = h.full_login("judy", PASSWORD, Some("opencode.use")).await;
    assert_eq!(status, 200, "{body}");
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh = body["refresh_token"].as_str().unwrap().to_string();
    let (_, unused_loc) = h.login_code("judy", PASSWORD, Some("opencode.use")).await;
    let unused_code = code_from_location(&unused_loc).unwrap();
    let new_hash = local_auth::hash_password(NEW_PASSWORD).unwrap();
    assert!(h.state.db.set_local_password("judy", &new_hash).unwrap());
    assert_eq!(h.mcp_status(&access).await, 401);
    let (rs, _) = h.refresh(&refresh).await;
    assert_eq!(rs, 400);
    let (cs, _) = h.exchange_code(&unused_code).await;
    assert_eq!(cs, 400);
    // Old password rejected generically; new password works.
    let (ls, _) = h.login_code("judy", PASSWORD, Some("opencode.use")).await;
    assert_eq!(ls, 401);
    let (ls, loc) = h
        .login_code("judy", NEW_PASSWORD, Some("opencode.use"))
        .await;
    assert_eq!(ls, 303, "{loc}");
    assert!(code_from_location(&loc).is_some());

    // --- token version bump ---
    h.add_account("karl", &[]);
    let (status, body, _) = h.full_login("karl", PASSWORD, Some("opencode.use")).await;
    assert_eq!(status, 200, "{body}");
    let access = body["access_token"].as_str().unwrap().to_string();
    let (_, unused_loc) = h.login_code("karl", PASSWORD, Some("opencode.use")).await;
    let unused_code = code_from_location(&unused_loc).unwrap();
    assert!(h.state.db.bump_local_token_version("karl").unwrap());
    assert_eq!(h.mcp_status(&access).await, 401);
    let (cs, cbody) = h.exchange_code(&unused_code).await;
    assert_eq!(cs, 400);
    assert_eq!(cbody["error"], "invalid_grant");
}

#[tokio::test]
async fn local_auth_opt_in_off_keeps_facade_and_login_disabled() {
    let h = spawn_local(|cfg, _| {
        cfg.local_auth_enabled = false;
    })
    .await;
    assert!(!h.state.config.facade_enabled());
    let challenge = stoa::util::sha256_b64url(VERIFIER);
    let authorize = h
        .client
        .get(format!("{}/authorize", h.base))
        .query(&[
            ("response_type", "code"),
            ("client_id", "test-client"),
            ("redirect_uri", REDIRECT_URI),
            ("state", "synthetic-state"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("scope", "opencode.use"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(authorize.status().as_u16(), 404);
    let login = h
        .client
        .post(format!("{}/authorize/login", h.base))
        .header("origin", &h.config_base)
        .form(&[
            ("pending_id", "synthetic-pending"),
            ("csrf", "synthetic-csrf"),
            ("username", "alice"),
            ("password", PASSWORD),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(login.status().as_u16(), 404);
    redaction_guard(&login.text().await.unwrap(), PASSWORD);
}

#[tokio::test]
async fn local_login_denies_nonloopback_client_behind_loopback_base_url() {
    let h = spawn_local(|cfg, _| {
        cfg.trusted_proxies = vec!["127.0.0.0/8".into()];
        cfg.base_url = cfg.base_url.replace("127.0.0.1", "localhost");
        cfg.resource_url = cfg.resource_url.replace("127.0.0.1", "localhost");
    })
    .await;
    h.add_account("remote-victim", &[]);
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let denied = h
        .post_login(
            &pid,
            &csrf,
            "remote-victim",
            PASSWORD,
            Some(&h.config_base),
            &[
                ("x-forwarded-for", "203.0.113.9"),
                ("x-forwarded-proto", "http"),
            ],
        )
        .await;
    assert_eq!(denied.status().as_u16(), 403);
    let body = denied.text().await.unwrap();
    assert!(body.contains("https_required"), "{body}");
    redaction_guard(&body, PASSWORD);

    // A peer explicitly configured as a trusted proxy must not receive the
    // direct-loopback plaintext exception, even with no forwarding headers.
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let no_headers = h
        .post_login(
            &pid,
            &csrf,
            "remote-victim",
            PASSWORD,
            Some(&h.config_base),
            &[],
        )
        .await;
    assert_eq!(no_headers.status().as_u16(), 403);
    let body = no_headers.text().await.unwrap();
    assert!(body.contains("https_required"), "{body}");
    redaction_guard(&body, PASSWORD);
}

#[tokio::test]
async fn local_login_genuine_direct_loopback_without_trusted_proxy_still_works() {
    let h = spawn_local(|cfg, _| {
        cfg.base_url = cfg.base_url.replace("127.0.0.1", "localhost");
        cfg.resource_url = cfg.resource_url.replace("127.0.0.1", "localhost");
    })
    .await;
    h.add_account("direct-victim", &[]);
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let allowed = h
        .post_login(
            &pid,
            &csrf,
            "direct-victim",
            PASSWORD,
            Some(&h.config_base),
            &[],
        )
        .await;
    assert_eq!(allowed.status().as_u16(), 303);
}

#[tokio::test]
async fn local_login_rejects_forwarded_only_and_proxied_plaintext() {
    let h = spawn_local(|cfg, _| {
        cfg.trusted_proxies = vec!["127.0.0.0/8".into()];
    })
    .await;
    h.add_account("proxy-victim", &[]);
    let https_origin = h.config_base.replacen("http://", "https://", 1);

    // A trusted loopback proxy sending only RFC 7239 Forwarded must not be
    // mistaken for a direct loopback request via the HTTP exception.
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let forwarded_only = h
        .post_login(
            &pid,
            &csrf,
            "proxy-victim",
            PASSWORD,
            Some(&h.config_base),
            &[("forwarded", "for=203.0.113.7;proto=http")],
        )
        .await;
    assert_eq!(forwarded_only.status().as_u16(), 403);
    let body = forwarded_only.text().await.unwrap();
    assert!(body.contains("unsupported_proxy_header"), "{body}");
    redaction_guard(&body, PASSWORD);

    // X-Forwarded-Host is also outside the supported header convention.
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let forwarded_host = h
        .post_login(
            &pid,
            &csrf,
            "proxy-victim",
            PASSWORD,
            Some(&h.config_base),
            &[("x-forwarded-host", "evil.invalid")],
        )
        .await;
    assert_eq!(forwarded_host.status().as_u16(), 403);
    let body = forwarded_host.text().await.unwrap();
    assert!(body.contains("unsupported_proxy_header"), "{body}");
    redaction_guard(&body, PASSWORD);

    // Via and X-Client-IP are unsupported forwarding indications; duplicate
    // X-Forwarded-For lines and malformed forwarding values are also denied.
    let rejected_cases: Vec<Vec<(&str, &str)>> = vec![
        vec![("via", "1.1 synthetic-proxy")],
        vec![("x-client-ip", "203.0.113.7")],
        vec![
            ("x-forwarded-for", "203.0.113.7"),
            ("x-forwarded-for", "203.0.113.8"),
            ("x-forwarded-proto", "https"),
        ],
        vec![
            ("x-forwarded-for", "not-an-ip"),
            ("x-forwarded-proto", "https"),
        ],
        vec![("x-forwarded-proto", "ftp")],
        vec![("x-forwarded-proto", "")],
    ];
    for headers in rejected_cases {
        let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
        let denied = h
            .post_login(
                &pid,
                &csrf,
                "proxy-victim",
                PASSWORD,
                Some(&https_origin),
                &headers,
            )
            .await;
        assert_eq!(denied.status().as_u16(), 403, "{headers:?}");
        let body = denied.text().await.unwrap();
        assert!(
            body.contains("unsupported_proxy_header"),
            "{headers:?}: {body}"
        );
        redaction_guard(&body, PASSWORD);
    }

    // Even supported headers do not enable proxied plaintext: the loopback
    // HTTP exception is direct-only even when X-Forwarded-For is loopback.
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let proxied_plain = h
        .post_login(
            &pid,
            &csrf,
            "proxy-victim",
            PASSWORD,
            Some(&h.config_base),
            &[
                ("x-forwarded-for", "127.0.0.2"),
                ("x-forwarded-proto", "http"),
            ],
        )
        .await;
    assert_eq!(proxied_plain.status().as_u16(), 403);
    let body = proxied_plain.text().await.unwrap();
    assert!(body.contains("https_required"), "{body}");
    redaction_guard(&body, PASSWORD);

    // Trusted proxy HTTPS remains accepted.
    let (pid, csrf, _) = h.start_authorize(Some("opencode.use")).await;
    let proxied_https = h
        .post_login(
            &pid,
            &csrf,
            "proxy-victim",
            PASSWORD,
            Some(&https_origin),
            &[
                ("x-forwarded-for", "203.0.113.7"),
                ("x-forwarded-proto", "https"),
            ],
        )
        .await;
    assert_eq!(proxied_https.status().as_u16(), 303);
}

#[test]
fn local_auth_rejects_unsafe_bind_for_loopback_http() {
    let dir = std::env::temp_dir().join(format!("stoa-bind-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let config = Config {
        bind: "0.0.0.0:0".into(),
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        base_url: "http://127.0.0.1:18765".into(),
        resource_url: "http://127.0.0.1:18765/mcp".into(),
        auth_disabled: false,
        local_auth_enabled: true,
        ..Config::default()
    };
    let err = match AppState::new(config) {
        Ok(_) => panic!("unsafe loopback HTTP bind must be rejected"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("loopback bind"), "{err}");
}

async fn run_cli(dir: &Path, args: &[&str], stdin_line: Option<&str>) -> (bool, Vec<u8>, Vec<u8>) {
    run_cli_with_stdin_policy(dir, args, stdin_line, false).await
}

async fn run_cli_early_exit(
    dir: &Path,
    args: &[&str],
    stdin_line: Option<&str>,
) -> (bool, Vec<u8>, Vec<u8>) {
    run_cli_with_stdin_policy(dir, args, stdin_line, true).await
}

async fn run_cli_with_stdin_policy(
    dir: &Path,
    args: &[&str],
    stdin_line: Option<&str>,
    stdin_early_exit_ok: bool,
) -> (bool, Vec<u8>, Vec<u8>) {
    use tokio::io::AsyncWriteExt;
    let bin = env!("CARGO_BIN_EXE_stoa");
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .env("STOA_DATA_DIR", dir)
        .env("STOA_UPSTREAM_ISSUER", "")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(line) = stdin_line {
        let mut stdin = child.stdin.take().unwrap();
        let write = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            Ok::<(), std::io::Error>(())
        }
        .await;
        match write {
            Ok(()) => {}
            Err(e)
                if stdin_early_exit_ok
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) => {}
            Err(e) => panic!("failed to write CLI stdin for {args:?}: {e}"),
        }
        drop(stdin);
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().await.unwrap();
    (out.status.success(), out.stdout, out.stderr)
}

#[tokio::test]
async fn lifecycle_cli_reads_password_from_stdin_and_redacts_output() {
    let dir = std::env::temp_dir().join(format!("stoa-cli-{}", rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();

    let (ok, out, err) = run_cli(
        &dir,
        &["local-user-add", "synthetic-cli"],
        Some("cli-fixture-password"),
    )
    .await;
    assert!(ok, "stderr: {}", String::from_utf8_lossy(&err));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(combined.contains("synthetic-cli"), "{combined}");
    redaction_guard(&combined, "cli-fixture-password");

    let db = Db::open(&dir.join("stoa.sqlite")).unwrap();
    let acct = db.get_local_account("synthetic-cli").unwrap().unwrap();
    assert!(acct.password_hash.starts_with("$argon2id$"));
    assert!(local_auth::verify_password(
        "cli-fixture-password",
        &acct.password_hash
    ));
    assert!(acct.is_active(stoa::util::now_secs()));
    let version1 = acct.token_version;

    // Password change via stdin bumps token version and output stays redacted.
    let (ok, out, err) = run_cli(
        &dir,
        &["local-user-passwd", "synthetic-cli"],
        Some("cli-fixture-password-v2"),
    )
    .await;
    assert!(ok, "stderr: {}", String::from_utf8_lossy(&err));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    redaction_guard(&combined, "cli-fixture-password-v2");
    let acct = db.get_local_account("synthetic-cli").unwrap().unwrap();
    assert_eq!(acct.token_version, version1 + 1);
    assert!(local_auth::verify_password(
        "cli-fixture-password-v2",
        &acct.password_hash
    ));

    // Disable/enable and list output never include password or PHC hash.
    let (ok, _, _) = run_cli(&dir, &["local-user-disable", "synthetic-cli"], None).await;
    assert!(ok);
    let (ok, out, err) = run_cli(&dir, &["local-user-list"], None).await;
    assert!(ok, "stderr: {}", String::from_utf8_lossy(&err));
    let listed = String::from_utf8_lossy(&out).to_string();
    assert!(listed.contains("synthetic-cli"), "{listed}");
    assert!(listed.contains("disabled"), "{listed}");
    redaction_guard(&listed, "cli-fixture-password-v2");
    // Password flags are rejected (stdin only).
    let (ok, _, err) = run_cli(
        &dir,
        &[
            "local-user-add",
            "bad-user",
            "--password",
            "secret-arg-password",
        ],
        None,
    )
    .await;
    assert!(!ok);
    assert!(!String::from_utf8_lossy(&err).contains("secret-arg-password"));
}

#[tokio::test]
async fn lifecycle_cli_rejects_unexpected_args_without_echoing_positional_password() {
    let dir = std::env::temp_dir().join(format!("stoa-cli-args-{}", rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    let dummy = "positional-dummy-password-123";
    let cases: Vec<Vec<&str>> = vec![
        vec!["local-user-add", "pos-user", dummy],
        vec!["local-user-add", "pos-user", "--password", dummy],
        vec!["local-user-passwd", "pos-user", dummy],
        vec!["local-user-disable", "pos-user", dummy],
        vec!["local-user-enable", "pos-user", dummy],
        vec!["local-user-expire", "pos-user", dummy],
        vec!["local-user-list", dummy],
    ];
    for args in cases {
        let (ok, out, err) = run_cli_early_exit(&dir, &args, Some(dummy)).await;
        assert!(!ok, "unexpected success for {args:?}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        redaction_guard(&combined, dummy);
    }
    let db = Db::open(&dir.join("stoa.sqlite")).unwrap();
    assert!(db.get_local_account("pos-user").unwrap().is_none());
}
