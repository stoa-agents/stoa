//! End-to-end tests of the knockd binary against a local stub of the stoa
//! server. No live system, no real CLI agent and no browser is involved: the
//! "agent CLI" is a shell script that records what it was given, and the
//! browser opener on PATH is a script that records that it was called.
#![cfg(unix)]

use serde_json::{json, Value};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use stoa_wire::sign;

const KNOCKD: &str = env!("CARGO_BIN_EXE_knockd");

// ------------------------------------------------------------------ helpers

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A scratch directory removed on drop.
struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("knockd-flow-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn count(dir: &Path) -> usize {
    fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

fn secret_bytes(raw: &str) -> Vec<u8> {
    stoa_wire::decode_whsec_secret(raw.trim()).unwrap()
}

/// POST a signed body to a local knockd the way stoa does; returns the status.
fn post_signed(url: &str, secret: &[u8], id: &str, body: &Value) -> (u16, String) {
    let body = serde_json::to_vec(body).unwrap();
    let ts = unix_now();
    let r = ureq::post(url)
        .set("content-type", "application/json")
        .set("webhook-id", id)
        .set("webhook-timestamp", &ts.to_string())
        .set("webhook-signature", &sign(secret, id, ts, &body))
        .send_bytes(&body);
    match r {
        Ok(resp) => (resp.status(), resp.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(c, resp)) => (c, resp.into_string().unwrap_or_default()),
        Err(e) => panic!("POST {url}: {e}"),
    }
}

fn knock_body(to: &str, from: &str, event_id: &str, message: &str) -> Value {
    json!({
        "eventId": event_id, "name": "knock.message", "timestamp": "2026-01-01T00:00:00Z",
        "data": {"to": to, "from": {"kind": "agent", "label": from}, "reply": {"via": "knock", "label": from},
                 "correlation_id": format!("c-{event_id}"), "message": message},
        "cursor": null
    })
}

// --------------------------------------------------------------- the stub

/// Stand-in for the stoa server: just the endpoints knockd calls. It records
/// every request and, on `events/subscribe`, performs the signed verification
/// challenge against the callback like the real server.
struct Stub {
    url: String,
    seen: Arc<Mutex<Vec<Value>>>,
    refuse_refresh: Arc<Mutex<bool>>,
    /// The server's inbox rows: unread until `read_at` is set by an ack.
    inbox: Arc<Mutex<Vec<Value>>>,
    fail_acks: Arc<Mutex<bool>>,
}

impl Stub {
    fn start() -> Stub {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let refuse_refresh = Arc::new(Mutex::new(false));
        let inbox: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_acks = Arc::new(Mutex::new(false));
        let (s2, r2) = (seen.clone(), refuse_refresh.clone());
        let (inbox2, fail2) = (inbox.clone(), fail_acks.clone());
        std::thread::spawn(move || {
            for mut req in server.incoming_requests() {
                let path = req.url().to_string();
                let auth = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("authorization"))
                    .map(|h| h.value.to_string())
                    .unwrap_or_default();
                let mut raw = String::new();
                let _ = req.as_reader().read_to_string(&mut raw);
                let body: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                let mut entry = json!({"path": path, "auth": auth});
                entry["ack"] = body["params"]["arguments"]["ack"].clone();
                let (code, resp) = match path.as_str() {
                    "/mcp" => {
                        let method = body["method"].as_str().unwrap_or("");
                        entry["method"] = json!(method);
                        entry["tool"] = body["params"]["name"].clone();
                        entry["label"] = body["params"]["arguments"]["label"].clone();
                        let rpc = |result: Value| json!({"jsonrpc": "2.0", "id": body["id"], "result": result});
                        match method {
                            "tools/call" if body["params"]["name"] == "knock.inbox" => {
                                let args = body["params"]["arguments"].clone();
                                let label = args["label"].as_str().unwrap_or_default();
                                let mut rows = inbox2.lock().unwrap();
                                let result = match args["ack"].as_array() {
                                    Some(_) if *fail2.lock().unwrap() => json!({
                                        "content": [{"type": "text", "text": "ack refused"}],
                                        "isError": true}),
                                    Some(ids) => {
                                        for r in rows.iter_mut() {
                                            if ids.contains(&r["event_id"]) {
                                                r["read_at"] = json!(unix_now());
                                            }
                                        }
                                        json!({"content": [{"type": "text", "text": "{\"acked\":1}"}]})
                                    }
                                    None => {
                                        let msgs: Vec<Value> = rows
                                            .iter()
                                            .filter(|r| {
                                                r["label"] == label && r["read_at"].is_null()
                                            })
                                            .cloned()
                                            .collect();
                                        let text =
                                            json!({"acked": 0, "messages": msgs}).to_string();
                                        json!({"content": [{"type": "text", "text": text}]})
                                    }
                                };
                                (200, rpc(result))
                            }
                            "tools/call" => (
                                200,
                                rpc(json!({"content": [{"type": "text", "text": "claimed"}]})),
                            ),
                            "events/subscribe" => {
                                let p = &body["params"];
                                let ok = challenge(
                                    p["delivery"]["url"].as_str().unwrap(),
                                    p["delivery"]["secret"].as_str().unwrap(),
                                );
                                entry["challenge_ok"] = json!(ok);
                                if ok {
                                    let label = p["arguments"]["label"].as_str().unwrap();
                                    (200, rpc(json!({"id": format!("sub_{label}")})))
                                } else {
                                    (
                                        200,
                                        json!({"jsonrpc": "2.0", "id": body["id"],
                                               "error": {"code": -32015, "message": "challenge failed"}}),
                                    )
                                }
                            }
                            _ => (200, rpc(json!({}))),
                        }
                    }
                    "/token" => {
                        if *r2.lock().unwrap() {
                            (400, json!({"error": "invalid_grant"}))
                        } else {
                            (
                                200,
                                json!({"access_token": "fresh-token", "expires_in": 3600,
                                       "refresh_token": "r2", "scope": "knock.send"}),
                            )
                        }
                    }
                    _ => (404, json!({"error": "not found"})),
                };
                s2.lock().unwrap().push(entry);
                let _ = req.respond(
                    tiny_http::Response::from_string(resp.to_string())
                        .with_status_code(code)
                        .with_header(
                            tiny_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/json"[..],
                            )
                            .unwrap(),
                        ),
                );
            }
        });
        Stub {
            url,
            seen,
            refuse_refresh,
            inbox,
            fail_acks,
        }
    }

    fn requests(&self) -> Vec<Value> {
        self.seen.lock().unwrap().clone()
    }

    /// Store a knock for `label` in the server's inbox (unread).
    fn queue_knock(&self, label: &str, event_id: &str, message: &str) {
        self.inbox.lock().unwrap().push(json!({
            "event_id": event_id,
            "label": label,
            "envelope": {"to": label, "from": {"kind": "agent", "label": "peer"},
                         "reply": {"via": "knock", "label": "peer"},
                         "correlation_id": format!("c-{event_id}"),
                         "message": message, "hop_count": 0},
            "received_at": unix_now(),
            "read_at": null,
        }));
    }

    fn unread(&self) -> usize {
        self.inbox
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["read_at"].is_null())
            .count()
    }

    fn set_fail_acks(&self, on: bool) {
        *self.fail_acks.lock().unwrap() = on;
    }

    fn calls(&self, method: &str, tool: Option<&str>) -> Vec<Value> {
        self.requests()
            .into_iter()
            .filter(|r| r["method"] == method && tool.is_none_or(|t| r["tool"] == t))
            .collect()
    }
}

/// The server's callback challenge: signed `verification` POST that must be
/// answered with the challenge echoed.
fn challenge(url: &str, secret: &str) -> bool {
    let c = "chal-123";
    let (code, body) = post_signed(
        url,
        &secret_bytes(secret),
        "evt_verify",
        &json!({"type": "verification", "challenge": c}),
    );
    code == 200 && serde_json::from_str::<Value>(&body).is_ok_and(|v| v["challenge"] == c)
}

// ------------------------------------------------------------- the sidecar

struct Knockd {
    home: Dir,
    port: u16,
    path: String,
    serve: Option<Child>,
}

impl Knockd {
    /// `init` a home with a callback on a free loopback port. `bin` is a
    /// directory put first on PATH (holds the fake browser opener).
    fn init(name: &str, server: &str, label: &str) -> Knockd {
        let home = Dir::new(name);
        let bin = home.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        // A browser opener that only records that it was called.
        let opener = bin.join("xdg-open");
        fs::write(
            &opener,
            format!(
                "#!/bin/sh\necho \"$@\" >> {}\n",
                home.path().join("browser-launched").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&opener, fs::Permissions::from_mode(0o755)).unwrap();
        let port = free_port();
        let k = Knockd {
            home,
            port,
            path: format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
            serve: None,
        };
        let out = k.run(&[
            "init",
            "--label",
            label,
            "--server",
            server,
            "--callback",
            &format!("http://127.0.0.1:{port}/knock"),
            "--listen",
            &format!("127.0.0.1:{port}"),
        ]);
        assert!(out.status.success(), "init: {}", text(&out));
        k
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(KNOCKD);
        c.args(args)
            .arg("--home")
            .arg(self.home.path())
            .env("PATH", &self.path)
            .env_remove("KNOCKD_HOME");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn config(&self) -> Value {
        serde_json::from_slice(&fs::read(self.home.path().join("config.json")).unwrap()).unwrap()
    }

    fn set_config(&self, f: impl FnOnce(&mut Value)) {
        let mut c = self.config();
        f(&mut c);
        // same atomic replace the real tool uses
        let tmp = self.home.path().join("config.json.edit");
        fs::write(&tmp, serde_json::to_vec_pretty(&c).unwrap()).unwrap();
        fs::rename(&tmp, self.home.path().join("config.json")).unwrap();
    }

    /// Pretend a previous interactive login happened.
    fn store_login(&self, expires_in: i64) {
        self.set_config(|c| c["client_id"] = json!("client-1"));
        fs::write(
            self.home.path().join("tokens.json"),
            json!({"access_token": "stored-token", "refresh_token": "r1",
                   "expires_at": unix_now() + expires_in, "scope": "knock.send"})
            .to_string(),
        )
        .unwrap();
    }

    fn start_serve(&mut self, extra: &[&str]) {
        let mut args = vec!["serve"];
        args.extend_from_slice(extra);
        let child = self
            .cmd(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.serve = Some(child);
        let url = format!("http://127.0.0.1:{}/healthz", self.port);
        eventually("serve answers /healthz", 15, || {
            ureq::get(&url).call().is_ok()
        });
    }

    fn healthy(&self) -> bool {
        ureq::get(&format!("http://127.0.0.1:{}/healthz", self.port))
            .call()
            .is_ok()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.home.path().join("knockd.log")).unwrap_or_default()
    }

    fn secret(&self, label: &str) -> Vec<u8> {
        let primary = self.config()["label"] == label;
        let p = if primary {
            self.home.path().join("secret.txt")
        } else {
            self.home.path().join(format!("inboxes/{label}/secret.txt"))
        };
        secret_bytes(&fs::read_to_string(p).unwrap())
    }

    fn knock_url(&self, label: &str) -> String {
        format!("http://127.0.0.1:{}/knock/{label}", self.port)
    }

    fn spool_new(&self, label: &str) -> PathBuf {
        if self.config()["label"] == label {
            self.home.path().join("spool/new")
        } else {
            self.home.path().join(format!("inboxes/{label}/spool/new"))
        }
    }

    fn browser_launched(&self) -> bool {
        self.home.path().join("browser-launched").exists()
    }
}

impl Drop for Knockd {
    fn drop(&mut self) {
        if let Some(c) = &mut self.serve {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// -------------------------------------------------------------------- tests

/// Polling mode: the knock is only in the server's inbox (no callback is
/// ever sent), and `serve` spools it within a poll interval.
#[test]
fn a_polling_inbox_receives_a_knock_within_one_interval_with_no_inbound_connection() {
    let stub = Stub::start();
    let mut k = Knockd::init("poll-receive", &stub.url, "main.claude");
    k.store_login(3600);
    k.set_config(|c| c["poll"] = json!({"interval_secs": 1, "max_backoff_secs": 2}));
    stub.queue_knock("main.claude", "evt-poll-1", "hello from afar");
    k.start_serve(&[]);
    eventually("the polled knock is spooled", 5, || {
        count(&k.spool_new("main.claude")) == 1
    });
    let spooled: Value = serde_json::from_slice(
        &fs::read(k.spool_new("main.claude").join("evt-poll-1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(spooled["eventId"], "evt-poll-1");
    assert_eq!(spooled["data"]["message"], "hello from afar");
    assert_eq!(spooled["data"]["from"]["label"], "peer");
    assert!(
        stub.calls("events/subscribe", None).is_empty(),
        "a polling inbox is not subscribed"
    );
    eventually("the knock is acknowledged", 5, || stub.unread() == 0);
}

/// Acked knocks leave the server's unread list; a knock whose ack failed
/// stays listed and is offered again, but is spooled only once.
#[test]
fn acknowledged_knocks_are_not_redelivered_and_unacknowledged_ones_are() {
    let stub = Stub::start();
    stub.set_fail_acks(true);
    let mut k = Knockd::init("poll-ack", &stub.url, "main.claude");
    k.store_login(3600);
    k.set_config(|c| c["poll"] = json!({"interval_secs": 1, "max_backoff_secs": 1}));
    stub.queue_knock("main.claude", "evt-a", "one");
    k.start_serve(&[]);
    eventually("the knock is spooled", 5, || {
        count(&k.spool_new("main.claude")) == 1
    });
    // the ack keeps failing: the server offers the same knock again and again
    eventually("the unacknowledged knock is offered again", 8, || {
        stub.calls("tools/call", Some("knock.inbox"))
            .iter()
            .filter(|c| c["ack"].is_null() && c["label"] == "main.claude")
            .count()
            >= 3
    });
    assert_eq!(stub.unread(), 1, "unacknowledged knock stays unread");
    assert_eq!(
        count(&k.spool_new("main.claude")),
        1,
        "a redelivered knock is not spooled twice"
    );

    stub.set_fail_acks(false);
    eventually("the knock is acknowledged", 8, || stub.unread() == 0);
    let acks = stub.calls("tools/call", Some("knock.inbox"));
    assert!(
        acks.iter().any(|c| c["ack"] == json!(["evt-a"])),
        "the ack names the spooled event"
    );
    assert_eq!(count(&k.spool_new("main.claude")), 1);
}

#[test]
fn serve_picks_up_a_new_label_without_restart() {
    let stub = Stub::start();
    let mut k = Knockd::init("reload", &stub.url, "main.claude");
    k.start_serve(&["--no-subscribe"]);
    let pid = k.serve.as_ref().unwrap().id();

    // an existing knock stays spooled across the reload
    let s_main = k.secret("main.claude");
    let (code, _) = post_signed(
        &k.knock_url("main.claude"),
        &s_main,
        "e-before",
        &knock_body("main.claude", "peer", "e-before", "first"),
    );
    assert_eq!(code, 200);

    // not served yet
    let (code, _) = post_signed(
        &k.knock_url("codex"),
        &s_main,
        "e-x",
        &knock_body("codex", "peer", "e-x", "hi"),
    );
    assert_eq!(code, 404);

    // add the label while serve runs (config only, no network)
    let out = k.run(&["inbox", "add", "codex", "--local"]);
    assert!(out.status.success(), "{}", text(&out));
    let s_codex = k.secret("codex");
    let body = knock_body("codex", "peer", "e-after", "second");
    eventually("the new label is routed", 10, || {
        post_signed(&k.knock_url("codex"), &s_codex, "e-after", &body).0 == 200
    });
    assert_eq!(count(&k.spool_new("codex")), 1);
    assert_eq!(count(&k.spool_new("main.claude")), 1, "spool survived");
    // each label still needs its own secret
    assert_eq!(
        post_signed(
            &k.knock_url("codex"),
            &s_main,
            "e-bad",
            &knock_body("codex", "peer", "e-bad", "x")
        )
        .0,
        401
    );
    assert_eq!(k.serve.as_ref().unwrap().id(), pid);
    assert!(k.healthy());

    // a config that no longer parses is ignored and the routes stay
    fs::write(k.home.path().join("config.json"), "{ not json").unwrap();
    eventually("bad config is reported", 10, || {
        k.log().contains("config reload skipped")
    });
    let body = knock_body("codex", "peer", "e-still", "third");
    assert_eq!(
        post_signed(&k.knock_url("codex"), &s_codex, "e-still", &body).0,
        200
    );
}

#[test]
fn inbox_add_registers_once_and_works_against_a_running_serve() {
    let stub = Stub::start();
    let mut k = Knockd::init("inboxadd", &stub.url, "main.claude");
    k.store_login(3600);
    k.start_serve(&["--no-subscribe"]);

    let out = k.run(&["inbox", "add", "codex"]);
    assert!(out.status.success(), "{}", text(&out));
    // claimed and subscribed once, with the stored token, no browser
    let claims = stub.calls("tools/call", Some("knock.register_subscriber"));
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0]["label"], "codex");
    assert_eq!(claims[0]["auth"], "Bearer stored-token");
    let subs = stub.calls("events/subscribe", None);
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["label"], "codex");
    assert_eq!(
        subs[0]["challenge_ok"], true,
        "the running serve answered the challenge for the new label"
    );
    assert_eq!(k.config()["inboxes"][0]["subscription_id"], "sub_codex");
    assert!(!k.browser_launched());

    // a knock for the label lands in its spool
    let (code, _) = post_signed(
        &k.knock_url("codex"),
        &k.secret("codex"),
        "e1",
        &knock_body("codex", "peer", "e1", "hello"),
    );
    assert_eq!(code, 200);
    assert_eq!(count(&k.spool_new("codex")), 1);

    // second run: nothing changes, nothing is sent
    let before = fs::read(k.home.path().join("config.json")).unwrap();
    let secret_before = fs::read(k.home.path().join("inboxes/codex/secret.txt")).unwrap();
    let out = k.run(&["inbox", "add", "codex"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(before, fs::read(k.home.path().join("config.json")).unwrap());
    assert_eq!(
        secret_before,
        fs::read(k.home.path().join("inboxes/codex/secret.txt")).unwrap()
    );
    assert_eq!(
        stub.calls("tools/call", Some("knock.register_subscriber"))
            .len(),
        1
    );
    assert_eq!(stub.calls("events/subscribe", None).len(), 1);
    assert_eq!(count(&k.spool_new("codex")), 1);
    assert_eq!(
        k.config()["inboxes"].as_array().unwrap().len(),
        1,
        "no duplicate registration"
    );
}

#[test]
fn claim_and_subscribe_use_the_stored_token_and_never_open_a_browser() {
    let stub = Stub::start();
    let mut k = Knockd::init("headless", &stub.url, "main.claude");
    k.store_login(3600);
    let out = k.run(&["inbox", "add", "codex", "--local"]);
    assert!(out.status.success(), "{}", text(&out));
    k.start_serve(&["--no-subscribe"]);

    let out = k.run(&["claim"]);
    assert!(out.status.success(), "{}", text(&out));
    let claims = stub.calls("tools/call", Some("knock.register_subscriber"));
    let mut labels: Vec<_> = claims.iter().map(|c| c["label"].clone()).collect();
    labels.sort_by_key(|l| l.to_string());
    assert_eq!(labels, [json!("codex"), json!("main.claude")]);
    assert!(claims.iter().all(|c| c["auth"] == "Bearer stored-token"));

    let out = k.run(&["subscribe"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(stub.calls("events/subscribe", None).len(), 2);

    // only the MCP endpoint was used: no sign-in or client registration
    assert!(
        stub.requests().iter().all(|r| r["path"] == "/mcp"),
        "{:?}",
        stub.requests()
    );
    assert!(!k.browser_launched());
}

#[test]
fn claim_and_subscribe_without_a_token_fail_clearly_and_never_open_a_browser() {
    let stub = Stub::start();
    let k = Knockd::init("notoken", &stub.url, "main.claude");
    for cmd in [
        vec!["claim"],
        vec!["subscribe"],
        vec!["inbox", "add", "codex"],
    ] {
        let out = k.run(&cmd);
        assert!(!out.status.success(), "{cmd:?} should fail");
        assert!(
            text(&out).contains("knockd login"),
            "{cmd:?}: {}",
            text(&out)
        );
    }
    assert!(stub.requests().is_empty(), "no request without a token");
    assert!(!k.browser_launched());
    // the inbox itself was still added locally; only registration failed
    assert_eq!(k.config()["inboxes"][0]["label"], "codex");
}

#[test]
fn claim_with_an_expired_unrefreshable_token_fails_without_a_browser() {
    let stub = Stub::start();
    let k = Knockd::init("expired", &stub.url, "main.claude");
    k.store_login(-3600);
    *stub.refuse_refresh.lock().unwrap() = true;
    let out = k.run(&["claim"]);
    assert!(!out.status.success());
    let t = text(&out);
    assert!(
        t.contains("token refresh failed") && t.contains("knockd login"),
        "{t}"
    );
    assert!(stub.calls("tools/call", None).is_empty());
    assert!(!k.browser_launched());
}

// ------------------------------------------------------- on_knock launch hook

/// A fake agent CLI: records its argv, working directory, one environment
/// variable and stdin to `<home>/record`, then exits with `code`.
fn fake_cli(home: &Path, code: i32) -> PathBuf {
    let script = home.join("fake-cli.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\n{{\n  echo \"argc=$#\"\n  for a in \"$@\"; do echo \"arg=$a\"; done\n  echo \"pwd=$(pwd)\"\n  echo \"env=$FAKE_CLI_ENV\"\n  echo \"stdin=$(cat)\"\n}} > \"{}/record\"\nexit {code}\n",
            home.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn with_hook(k: &Knockd, hook: Value) {
    k.set_config(|c| c["on_knock"] = hook);
}

fn audit(k: &Knockd) -> Vec<Value> {
    fs::read_to_string(k.home.path().join("launches.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn send_member_knock(k: &Knockd, id: &str, message: &str) {
    let (code, _) = post_signed(
        &k.knock_url("main.claude"),
        &k.secret("main.claude"),
        id,
        &knock_body("main.claude", "planner", id, message),
    );
    assert_eq!(code, 200);
}

#[test]
fn on_knock_launches_the_cli_with_the_knock_payload() {
    let stub = Stub::start();
    let mut k = Knockd::init("hook-ok", &stub.url, "main.claude");
    let work = Dir::new("hook-ok-cwd");
    let cli = fake_cli(k.home.path(), 0);
    with_hook(
        &k,
        json!({"members": ["planner"], "cwd": work.path(), "grace_secs": 0,
               "templates": {"claude.fresh": [cli, "{cwd}", "{permission_mode}", "{prompt}"]}}),
    );
    k.start_serve(&["--no-subscribe"]);
    send_member_knock(&k, "evt1", "please review");

    let record = k.home.path().join("record");
    eventually("the fake CLI ran", 20, || record.exists());
    eventually("the exit is audited", 10, || {
        audit(&k).iter().any(|a| a["event"] == "exit")
    });
    let rec = fs::read_to_string(&record).unwrap();
    assert!(rec.contains("argc=3\n"), "{rec}");
    assert!(
        rec.contains(&format!("arg={}\n", work.path().display())),
        "{rec}"
    );
    assert!(rec.contains("arg=acceptEdits\n"), "{rec}");
    // the prompt frames the knock: sender, correlation, request text
    assert!(rec.contains("Knock from planner"), "{rec}");
    assert!(rec.contains("planner asks: please review"), "{rec}");
    assert!(rec.contains("correlation c-evt1"), "{rec}");
    assert!(rec.contains(&format!(
        "pwd={}\n",
        fs::canonicalize(work.path()).unwrap().display()
    )));
    assert!(rec.contains("stdin=\n"), "stdin is empty: {rec}");

    let a = audit(&k);
    let launch = a.iter().find(|a| a["event"] == "launch").unwrap();
    assert_eq!(launch["event_ids"], json!(["evt1"]));
    assert_eq!(launch["sender"], json!(["planner"]));
    assert_eq!(launch["argv"][0], json!(cli));
    let exit = a.iter().find(|a| a["event"] == "exit").unwrap();
    assert_eq!(exit["exit_code"], 0);
    assert_eq!(count(&k.home.path().join("spool/failed")), 0);

    // a sender outside `members` is refused at the edge and never launches
    let (code, _) = post_signed(
        &k.knock_url("main.claude"),
        &k.secret("main.claude"),
        "evt2",
        &knock_body("main.claude", "stranger", "evt2", "let me in"),
    );
    assert_eq!(code, 403);
}

#[test]
fn a_failing_hook_is_audited_and_serve_keeps_running() {
    let stub = Stub::start();
    let mut k = Knockd::init("hook-fail", &stub.url, "main.claude");
    let work = Dir::new("hook-fail-cwd");
    let cli = fake_cli(k.home.path(), 7);
    with_hook(
        &k,
        json!({"members": ["planner"], "cwd": work.path(), "grace_secs": 0,
               "templates": {"claude.fresh": [cli, "{prompt}"]}}),
    );
    k.start_serve(&["--no-subscribe"]);
    send_member_knock(&k, "bad1", "do the thing");

    eventually("the failing exit is audited", 20, || {
        audit(&k)
            .iter()
            .any(|a| a["event"] == "exit" && a["exit_code"] == 7)
    });
    // the knock is kept for inspection, not replayed, and serve is fine
    eventually("the knock moved to failed/", 5, || {
        count(&k.home.path().join("spool/failed")) == 1
    });
    assert_eq!(
        audit(&k).iter().filter(|a| a["event"] == "launch").count(),
        1
    );
    assert!(k.healthy());
    assert!(k.serve.as_mut().unwrap().try_wait().unwrap().is_none());
    send_member_knock(&k, "bad2", "still accepting");
    assert_eq!(count(&k.home.path().join("spool/failed")), 1);
    let status = k.run(&["status"]);
    assert!(text(&status).contains("exit 7"), "{}", text(&status));
}

#[test]
fn a_hung_trigger_is_killed_and_the_knock_goes_back_to_the_spool() {
    let stub = Stub::start();
    let mut k = Knockd::init("hook-timeout", &stub.url, "main.claude");
    let work = Dir::new("hook-timeout-cwd");
    with_hook(
        &k,
        json!({"members": ["planner"], "cwd": work.path(), "grace_secs": 0,
               "trigger": ["sleep", "600"], "trigger_timeout_secs": 1}),
    );
    k.start_serve(&["--no-subscribe"]);
    send_member_knock(&k, "slow1", "go");

    eventually("the trigger timeout is logged", 20, || {
        k.log().contains("timed out after 1s")
    });
    eventually("the knock is back in the spool", 5, || {
        count(&k.home.path().join("spool/new")) == 1
    });
    assert!(audit(&k).iter().all(|a| a["event"] != "launch"));
    assert!(k.healthy());
    assert!(k.serve.as_mut().unwrap().try_wait().unwrap().is_none());
}

// -------------------------------------------------------------------- doctor

#[test]
fn doctor_passes_when_the_callback_reaches_serve() {
    let stub = Stub::start();
    let mut k = Knockd::init("doctor-ok", &stub.url, "main.claude");
    assert!(k
        .run(&["inbox", "add", "codex", "--local"])
        .status
        .success());
    k.start_serve(&["--no-subscribe"]);
    let out = k.run(&["doctor"]);
    assert!(out.status.success(), "{}", text(&out));
    let t = text(&out);
    assert!(
        t.contains("ok    main.claude") && t.contains("ok    codex"),
        "{t}"
    );
}

#[test]
fn doctor_fails_when_the_knock_prefix_is_not_routed() {
    // a server that answers, but 404s everything under /knock
    let stub = Stub::start();
    let k = Knockd::init("doctor-404", &stub.url, "main.claude");
    k.set_config(|c| c["callback_url"] = json!(format!("{}/knock", stub.url)));
    let out = k.run(&["doctor"]);
    assert!(!out.status.success(), "{}", text(&out));
    let t = text(&out);
    assert!(t.contains("HTTP 404") && t.contains("/knock/*"), "{t}");
}

#[test]
fn doctor_fails_when_nothing_is_listening() {
    let stub = Stub::start();
    let k = Knockd::init("doctor-down", &stub.url, "main.claude");
    let out = k.run(&["doctor"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("nothing answered"), "{}", text(&out));
}

#[test]
fn doctor_rejects_a_server_that_answers_without_the_secret() {
    // 200 but no challenge echo: must not count as reachable
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let _ = req.respond(tiny_http::Response::from_string("{}"));
        }
    });
    let k = Knockd::init("doctor-noecho", &url, "main.claude");
    k.set_config(|c| c["callback_url"] = json!(format!("{url}/knock")));
    let out = k.run(&["doctor"]);
    assert!(!out.status.success(), "{}", text(&out));
}
