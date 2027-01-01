//! End-to-end knock test against the real `stoa` server binary (and, for the
//! inbox recipes, the real `knockd` binary): no stub of either side. The three
//! delivery recipes are exercised in one run, and each receiver rejects a
//! tampered signature, body or timestamp. The only in-test pieces are the two
//! plain webhook receivers (recipes 1 and 2) and the sender's HTTP client.
//! Test names start with `e2e_` so `scripts/verify.sh` runs them as their own
//! stage.
#![cfg(all(feature = "knock", unix))]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{Router, body::Bytes, extract::State, http::HeaderMap, routing::post};
use serde_json::{Value, json};
use stoa::util::sha256_hex;

const ADMIN: &str = "e2e-admin-key-0123456789abcdef";
const OWNER: &str = "e2e-owner-key-0123456789abcdef";
const SENDER: &str = "e2e-sender-key-0123456789abcde";
const REPLIER: &str = "e2e-replier-key-0123456789abcd";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for: {what}");
}

fn structured(v: &Value) -> Value {
    v.pointer("/result/structuredContent")
        .cloned()
        .unwrap_or_else(|| panic!("no structuredContent in {v}"))
}

/// A scratch directory removed on drop.
struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("stoa-e2e-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The real server binary, started with a throwaway data directory.
struct Server {
    base: String,
    client: reqwest::Client,
    _proc: Kill,
    _dir: Dir,
}

async fn start_server() -> Server {
    let dir = Dir::new(&format!("server-{}", free_port()));
    let secrets = dir.0.join("secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::create_dir_all(dir.0.join("data")).unwrap();
    let keys = json!([
        {"name": "admin", "key_sha256": sha256_hex(ADMIN), "scopes": ["stoa.admin"]},
        {"name": "owner", "key_sha256": sha256_hex(OWNER), "scopes": ["knock.send"]},
        {"name": "sender", "key_sha256": sha256_hex(SENDER), "scopes": ["knock.send"]},
        {"name": "replier", "key_sha256": sha256_hex(REPLIER), "scopes": ["knock.send"]},
    ]);
    std::fs::write(secrets.join("static-keys.json"), keys.to_string()).unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let child = Command::new(env!("CARGO_BIN_EXE_stoa"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("STOA_BIND", format!("127.0.0.1:{port}"))
        .env("STOA_BASE_URL", &base)
        .env("STOA_ALLOWED_HOSTS", "127.0.0.1")
        .env("STOA_DATA_DIR", dir.0.join("data"))
        .env("STOA_SECRETS_DIR", &secrets)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the stoa binary");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut up = false;
    for _ in 0..100 {
        if client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "the stoa binary did not come up");
    Server {
        base,
        client,
        _proc: Kill(child),
        _dir: dir,
    }
}

impl Server {
    async fn rpc(&self, key: &str, method: &str, params: Value) -> Value {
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
        let text = resp.text().await.unwrap();
        serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}))
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> Value {
        let v = self
            .rpc(key, "tools/call", json!({"name": name, "arguments": args}))
            .await;
        assert!(v.get("error").is_none(), "{name}: {v}");
        v
    }
    async fn send_knock(&self, to: &str, correlation: &str, message: &str) -> Value {
        let resp = self
            .client
            .post(format!("{}/knock", self.base))
            .header("authorization", format!("Bearer {SENDER}"))
            .json(&json!({
                "to": to,
                "from": {"kind": "agent", "label": "e2e-sender"},
                "reply": {"via": "stoa", "label": "e2e-sender"},
                "correlation_id": correlation,
                "message": message,
                "hop_count": 0,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.json().await.unwrap()
    }
}

/// One request a receiver saw: the raw bytes matter, they are what is signed.
#[derive(Clone)]
struct Hit {
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Hit {
    fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn is_challenge(&self) -> bool {
        self.json()["type"] == "verification"
    }
    /// A receiver's check, exactly what Standard Webhooks asks of one.
    fn verifies(&self, secret: &str, tamper: Tamper) -> bool {
        let key = stoa_wire::decode_whsec_secret(secret).unwrap();
        let mut id = self.header("webhook-id");
        let mut ts: i64 = self.header("webhook-timestamp").parse().unwrap_or(0);
        let mut sig = self.header("webhook-signature");
        let mut body = self.body.clone();
        match tamper {
            Tamper::None => {}
            Tamper::Signature => sig = format!("v1,{}", "AAAA".repeat(11)),
            Tamper::Timestamp => ts += 1,
            Tamper::Body => body.push(b' '),
            Tamper::Id => id.push('x'),
        }
        stoa_wire::verify(&key, &id, ts, &body, &sig) && stoa_wire::timestamp_fresh(now(), ts)
    }
}

#[derive(Clone, Copy)]
enum Tamper {
    None,
    Signature,
    Timestamp,
    Body,
    Id,
}

type Hits = Arc<Mutex<Vec<Hit>>>;

/// A plain receiver for recipes 1 and 2; answers verification challenges.
async fn start_receiver() -> (String, Hits) {
    let hits: Hits = Arc::default();
    let app = Router::new()
        .route(
            "/hook",
            post(
                |State(hits): State<Hits>, headers: HeaderMap, body: Bytes| async move {
                    let hit = Hit {
                        headers,
                        body: body.to_vec(),
                    };
                    let reply = if hit.is_challenge() {
                        stoa_wire::challenge_response(&hit.json()["challenge"])
                    } else {
                        json!({"ok": true})
                    };
                    hits.lock().unwrap().push(hit);
                    axum::Json(reply)
                },
            ),
        )
        .with_state(hits.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/hook"), hits)
}

fn messages(hits: &Hits) -> Vec<Hit> {
    hits.lock()
        .unwrap()
        .iter()
        .filter(|h| !h.is_challenge())
        .cloned()
        .collect()
}

fn assert_signed_and_tamper_proof(hit: &Hit, secret: &str) {
    assert!(hit.verifies(secret, Tamper::None), "good delivery rejected");
    for t in [
        Tamper::Signature,
        Tamper::Timestamp,
        Tamper::Body,
        Tamper::Id,
    ] {
        assert!(!hit.verifies(secret, t), "tampered delivery accepted");
    }
}

#[tokio::test]
async fn e2e_webhook_backend_delivers_signed_and_tampering_is_rejected() {
    let server = start_server().await;
    let (hook, hits) = start_receiver().await;
    let v = server
        .tool(
            OWNER,
            "knock.register_subscriber",
            json!({"label": "e2e-hook", "backend": "webhook", "endpoint_url": hook}),
        )
        .await;
    let secret = structured(&v)["signing_secret"]
        .as_str()
        .expect("a generated signing secret is returned once")
        .to_string();

    let receipt = server
        .send_knock("e2e-hook", "webhook-1", "hello hook")
        .await;
    assert_eq!(receipt["status"], "delivered", "{receipt}");
    let got = messages(&hits);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].json()["data"]["message"], "hello hook");
    assert_signed_and_tamper_proof(&got[0], &secret);
    // A different secret does not verify: the signature is per subscriber.
    assert!(!got[0].verifies(&stoa_wire::encode_whsec_secret(&[7u8; 32]), Tamper::None));
}

#[tokio::test]
async fn e2e_mcp_events_subscription_delivers_signed_and_tampering_is_rejected() {
    let server = start_server().await;
    let (hook, hits) = start_receiver().await;
    server
        .tool(
            OWNER,
            "knock.register_subscriber",
            json!({"label": "e2e-events", "backend": "mcp-events"}),
        )
        .await;
    let secret = stoa_wire::encode_whsec_secret(&[42u8; 32]);
    let sub = server
        .rpc(
            OWNER,
            "events/subscribe",
            json!({"name": "knock.message", "arguments": {"label": "e2e-events"},
                   "delivery": {"mode": "webhook", "url": hook, "secret": secret},
                   "cursor": null}),
        )
        .await;
    assert!(sub["result"]["id"].is_string(), "subscribe failed: {sub}");
    assert!(
        hits.lock().unwrap().iter().any(Hit::is_challenge),
        "the server must verify the callback with a challenge"
    );

    let receipt = server
        .send_knock("e2e-events", "events-1", "hello events")
        .await;
    assert_eq!(receipt["status"], "delivered", "{receipt}");
    eventually("the event delivery", 10, || !messages(&hits).is_empty());
    let got = messages(&hits);
    assert_eq!(got[0].json()["name"], "knock.message");
    assert_eq!(got[0].json()["data"]["message"], "hello events");
    assert_signed_and_tamper_proof(&got[0], &secret);
}

fn knockd_binary() -> PathBuf {
    if let Ok(p) = std::env::var("STOA_E2E_KNOCKD") {
        return PathBuf::from(p);
    }
    let sibling = Path::new(env!("CARGO_BIN_EXE_stoa")).with_file_name("knockd");
    // `cargo test -p stoa` does not build a sibling package. Ask cargo once
    // per suite, even if a previous run left an older binary in the target.
    static BUILD: std::sync::Once = std::sync::Once::new();
    BUILD.call_once(|| {
        let cargo = option_env!("CARGO").unwrap_or("cargo");
        let status = Command::new(cargo)
            .args(["build", "--locked", "-p", "knockd"])
            .status()
            .expect("run cargo to build knockd");
        assert!(status.success(), "cargo build -p knockd failed");
    });
    sibling
}

fn knockd(bin: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bin)
        .args(args)
        .arg("--home")
        .arg(home)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .expect("run knockd")
}

fn count(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

/// Stand-ins for two local agents: one receiver, separate labels, no tunnel
/// or model accounts. Run with --nocapture to see the request and reply.
#[tokio::test]
async fn e2e_two_agents() {
    const CLAUDE: &str = "demo.claude";
    const CODEX: &str = "demo.codex";
    let bin = knockd_binary();
    let server = start_server().await;
    let home = Dir::new("two-agents");
    let run = |args: &[&str]| {
        let out = knockd(&bin, &home.0, args);
        assert!(out.status.success(), "knockd {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "init",
        "--server",
        &server.base,
        "--label",
        CLAUDE,
        "--callback",
        "http://127.0.0.1/knock",
        "--listen",
        "127.0.0.1:0",
    ]);
    run(&["inbox", "add", CODEX, "--local"]);

    // Use the test server's knock.send key in place of an interactive login.
    // Both inboxes poll, so neither callback is contacted.
    let path = home.0.join("config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let poll = json!({"interval_secs": 1, "max_backoff_secs": 1});
    config["poll"] = poll.clone();
    config["inboxes"][0]["poll"] = poll;
    config["client_id"] = json!("demo");
    std::fs::write(path, config.to_string()).unwrap();
    std::fs::write(
        home.0.join("tokens.json"),
        json!({"access_token": OWNER, "expires_at": now() + 3600}).to_string(),
    )
    .unwrap();
    run(&["claim"]);
    let _serve = Kill(
        Command::new(&bin)
            .args(["serve", "--home"])
            .arg(&home.0)
            .env_clear()
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn the shared knockd receiver"),
    );

    let expect_empty = |label: &str, timeout: &str| {
        let out = knockd(
            &bin,
            &home.0,
            &["wait", "--label", label, "--timeout", timeout],
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "unexpected knock on {label}: {out:?}"
        );
    };
    let exchange = async |key: &str, to: &str, args: Value| {
        let receipt = structured(&server.tool(key, "knock.send", args.clone()).await);
        assert_eq!(receipt["status"], "delivered", "{receipt}");
        assert_eq!(receipt["backend"], "inbox");
        assert_eq!(receipt["to"], to);

        let output = run(&["wait", "--label", to, "--timeout", "15"]);
        let line = output.trim().strip_prefix("KNOCK ").expect("one knock");
        let got: Value = serde_json::from_str(line).unwrap();
        assert_eq!(got["to"], to);
        assert_eq!(got["from"], args["from"]);
        assert_eq!(got["reply"], args["reply"]);
        assert_eq!(got["correlation_id"], "trial-001");
        assert_eq!(got["message"], args["message"]);
        let from = got["from"]["label"].as_str().unwrap();
        let message = got["message"].as_str().unwrap();
        println!("{from} -> {to}: {message}");
        got
    };
    let request = exchange(
        SENDER,
        CODEX,
        json!({
            "to": CODEX,
            "from": {"kind": "agent", "label": CLAUDE},
            "reply": {"via": "stoa", "label": CLAUDE},
            "correlation_id": "trial-001",
            "message": "Can you see this test?",
        }),
    )
    .await;
    // Claude must not have received its own request.
    expect_empty(CLAUDE, "0");
    // Use the return address and correlation from the received knock.
    exchange(
        REPLIER,
        CLAUDE,
        json!({
            "to": request["reply"]["label"],
            "from": {"kind": "agent", "label": CODEX},
            "correlation_id": request["correlation_id"],
            "message": "Received",
        }),
    )
    .await;
    for label in [CLAUDE, CODEX] {
        expect_empty(label, "3");
    }
}

#[tokio::test]
async fn e2e_knockd_inbox_receives_spools_and_rejects_tampering() {
    let bin = knockd_binary();
    let server = start_server().await;
    let home = Dir::new(&format!("knockd-{}", free_port()));
    let port = free_port();
    let callback = format!("http://127.0.0.1:{port}/knock");
    let listen = format!("127.0.0.1:{port}");
    let init = knockd(
        &bin,
        &home.0,
        &[
            "init",
            "--label",
            "e2e-inbox",
            "--callback",
            &callback,
            "--server",
            &server.base,
            "--listen",
            &listen,
        ],
    );
    assert!(init.status.success(), "knockd init: {init:?}");
    let secret = std::fs::read_to_string(home.0.join("secret.txt"))
        .unwrap()
        .trim()
        .to_string();

    // `serve` (the receiver) runs as a real process. Subscribing is done here
    // with the owner's key, so no browser sign-in is needed.
    let serve = Command::new(&bin)
        .args(["serve", "--no-subscribe", "--home"])
        .arg(&home.0)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn knockd serve");
    let _serve = Kill(serve);
    eventually("knockd to listen", 10, || {
        std::net::TcpStream::connect(&listen).is_ok()
    });

    server
        .tool(
            OWNER,
            "knock.register_subscriber",
            json!({"label": "e2e-inbox", "backend": "mcp-events"}),
        )
        .await;
    let sub = server
        .rpc(
            OWNER,
            "events/subscribe",
            json!({"name": "knock.message", "arguments": {"label": "e2e-inbox"},
                   "delivery": {"mode": "webhook", "url": callback, "secret": secret},
                   "cursor": null}),
        )
        .await;
    assert!(
        sub["result"]["id"].is_string(),
        "stoa could not verify knockd's callback: {sub}"
    );

    let receipt = server
        .send_knock("e2e-inbox", "inbox-1", "hello inbox")
        .await;
    assert_eq!(receipt["status"], "delivered", "{receipt}");
    let spool = home.0.join("spool/new");
    eventually("the knock in the spool", 10, || count(&spool) == 1);
    let wait = knockd(
        &bin,
        &home.0,
        &["wait", "--label", "e2e-inbox", "--timeout", "10", "--peek"],
    );
    let out = String::from_utf8_lossy(&wait.stdout).to_string();
    assert!(wait.status.success(), "knockd wait: {out}");
    assert!(
        out.contains("KNOCK") && out.contains("hello inbox") && out.contains("e2e-sender"),
        "{out}"
    );

    // Tampering with a real delivery is refused by the real receiver and
    // nothing more is spooled.
    let body = br#"{"eventId":"evt_tamper","name":"knock.message","timestamp":"2026-01-01T00:00:00Z","data":{"to":"e2e-inbox","from":{"kind":"agent","label":"e2e-sender"},"reply":{"via":"stoa","label":"e2e-sender"},"correlation_id":"t","message":"forged"},"cursor":null}"#;
    let key = stoa_wire::decode_whsec_secret(&secret).unwrap();
    let post = |id: &str, ts: i64, sig: String, body: Vec<u8>| {
        let client = server.client.clone();
        let url = callback.clone();
        let id = id.to_string();
        async move {
            client
                .post(url)
                .header("content-type", "application/json")
                .header("webhook-id", id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", sig)
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let ts = now();
    let good = stoa_wire::sign(&key, "evt_tamper", ts, body);
    let mut body_changed = body.to_vec();
    body_changed.extend_from_slice(b" ");
    let stale = ts - 3600;
    let cases = [
        (
            "signature",
            post(
                "evt_tamper",
                ts,
                "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                body.to_vec(),
            )
            .await,
        ),
        (
            "body",
            post("evt_tamper", ts, good.clone(), body_changed).await,
        ),
        (
            "timestamp",
            post("evt_tamper", ts + 1, good.clone(), body.to_vec()).await,
        ),
        (
            "stale timestamp, validly signed",
            post(
                "evt_tamper",
                stale,
                stoa_wire::sign(&key, "evt_tamper", stale, body),
                body.to_vec(),
            )
            .await,
        ),
    ];
    for (what, status) in cases {
        assert!(
            (400..500).contains(&status),
            "tampered {what}: HTTP {status}"
        );
    }
    assert_eq!(count(&spool), 1, "a tampered delivery was spooled");
    // And the untampered request is accepted, so the rejections were about
    // the tampering and not about the request shape.
    assert_eq!(post("evt_tamper", ts, good, body.to_vec()).await, 200);
    eventually("the genuine knock", 10, || count(&spool) == 2);
}
