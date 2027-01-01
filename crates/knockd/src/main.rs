//! knockd — sidecar that receives stoa knock events and wakes a waiting agent.
//!
//! stoa's `mcp-events` knock backend delivers each knock as a signed
//! Standard Webhooks POST to a public callback URL (OpenAI-style "MCP
//! Events": `events/subscribe` with `delivery.mode = "webhook"`). knockd:
//!
//!   init       write config (server, label, public callback URL, listen addr)
//!              and generate the whsec_ signing secret
//!   login      register as its own public OAuth client (DCR + PKCE), sign in
//!              once in the browser, claim the label with backend mcp-events
//!   serve      HTTP receiver: answers the subscription challenge, verifies
//!              signatures, spools each knock to disk; (re)subscribes on start
//!   claim      claim every label with the stored token (no browser)
//!   doctor     probe that each inbox's public callback URL reaches `serve`
//!   subscribe  (re)subscribe the label (needs `serve` running)
//!   wait       block until a spooled knock exists, print it, exit (wakes the
//!              agent that started it); --timeout SECS, --peek
//!   status     show config, token state, spool counts
//!   test-deliver  POST a locally signed fake knock to the running `serve`
//!
//! State lives in --home / $KNOCKD_HOME / %USERPROFILE%\.knockd.

mod launch;

use launch::OnKnock;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stoa_wire::{sign, verify};

type R<T> = Result<T, String>;

const PROTOCOL_VERSION: &str = "2025-06-18";
const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
const DEFAULT_REDIRECT_PORT: u16 = 8791;
const DEFAULT_SCOPE: &str = "knock.send offline_access";
const MAX_BODY: u64 = 256 * 1024;

trait Ctx<T> {
    fn ctx(self, msg: &str) -> R<T>;
}
impl<T, E: std::fmt::Display> Ctx<T> for Result<T, E> {
    fn ctx(self, msg: &str) -> R<T> {
        self.map_err(|e| format!("{msg}: {e}"))
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct Config {
    server: String,
    label: String,
    callback_url: String,
    listen: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    subscription_id: Option<String>,
    /// Additional inboxes served next to the primary one (`label` above,
    /// which keeps `secret.txt` and `spool/` in the home dir). Absent in
    /// single-label configs, which therefore load and save unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inboxes: Vec<ExtraInbox>,
    /// Launch profile of the primary inbox (see `launch.rs`); optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on_knock: Option<OnKnock>,
    /// Polling mode for the primary inbox (see `Poll`); absent = webhook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    poll: Option<Poll>,
}

/// Polling mode for an inbox that cannot accept a push. `serve` asks the
/// server for pending knocks over an outbound MCP call (`knock.inbox`) and
/// acknowledges what it has spooled. While knocks keep arriving the wait is
/// `interval_secs`; each empty or failed poll doubles it, up to
/// `max_backoff_secs`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Poll {
    #[serde(default = "default_poll_interval")]
    interval_secs: u64,
    #[serde(default = "default_poll_max_backoff")]
    max_backoff_secs: u64,
}

fn default_poll_interval() -> u64 {
    30
}

fn default_poll_max_backoff() -> u64 {
    300
}

impl Poll {
    fn validate(&self) -> R<()> {
        if self.interval_secs == 0 {
            return Err("poll.interval_secs must be at least 1".into());
        }
        if self.max_backoff_secs < self.interval_secs {
            return Err("poll.max_backoff_secs must be at least poll.interval_secs".into());
        }
        Ok(())
    }
}

/// Config entry for an additional inbox. A `callback_url` override must have
/// the path `/knock/<label>` (that is the path `serve` routes by). Secret and spool default to
/// `<home>/inboxes/<label>/{secret.txt,spool}`.
#[derive(Serialize, Deserialize, Clone, Default)]
struct ExtraInbox {
    label: String,
    /// Optional launch profile for this inbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on_knock: Option<OnKnock>,
    /// Public URL stoa delivers to. Default: the primary callback's origin
    /// + `/knock/<label>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spool_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subscription_id: Option<String>,
    /// Polling mode for this inbox (see `Poll`); absent = webhook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    poll: Option<Poll>,
}

/// One effective inbox (the legacy single label is the first element).
#[derive(Clone, Debug)]
struct Inbox {
    label: String,
    callback_url: String,
    secret_path: PathBuf,
    spool: PathBuf,
    primary: bool,
    on_knock: Option<OnKnock>,
    poll: Option<Poll>,
}

/// Labels become directory names: letters, digits, `_`, `-` and inner dots
/// only (no leading/trailing dot, so never `.`/`..`), and no Windows
/// reserved device names.
fn valid_label(l: &str) -> bool {
    if l.is_empty() || l.len() > 96 || l.starts_with('.') || l.ends_with('.') {
        return false;
    }
    if !l
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return false;
    }
    let stem = l.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    !reserved
}

/// Config paths are relative to the knockd home and must stay inside it:
/// absolute paths are rejected and `..` may not climb out. knockd runs as the
/// user so this crosses no privilege boundary today; it is defence in depth
/// in case the config is ever written by something other than the user.
fn resolve_path(home: &Path, p: &str) -> R<PathBuf> {
    use std::path::Component;
    let mut out = home.to_path_buf();
    let mut depth = 0usize;
    for c in Path::new(p).components() {
        match c {
            Component::Normal(n) => {
                out.push(n);
                depth += 1;
            }
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => {
                out.pop();
                depth -= 1;
            }
            _ => {
                return Err(format!(
                    "path {p:?} must be relative to the knockd home and stay inside it"
                ))
            }
        }
    }
    Ok(out)
}

fn is_reparse(md: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        md.file_attributes() & 0x400 != 0 || md.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        md.file_type().is_symlink()
    }
}

/// Reject `target` unless it is inside the canonical home. Every existing
/// component below home must not be a symlink/junction/reparse point (so
/// nobody can plant one to redirect writes), and the deepest existing
/// ancestor must canonicalize to somewhere under the canonical home
/// (component-wise `starts_with`, not a string prefix). Call again after
/// creating the directories.
fn confine(home: &Path, target: &Path) -> R<()> {
    let rel = target
        .strip_prefix(home)
        .map_err(|_| format!("{} is outside the knockd home", target.display()))?;
    let mut cur = home.to_path_buf();
    let mut deepest = cur.clone();
    for c in rel.components() {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse(&md) {
                    return Err(format!(
                        "{} is a symlink/junction; refusing to follow it out of the knockd home",
                        cur.display()
                    ));
                }
                deepest = cur.clone();
            }
            Err(_) => break,
        }
    }
    let canon_home = fs::canonicalize(home).ctx("canonicalize knockd home")?;
    let canon = fs::canonicalize(&deepest).ctx(&format!("canonicalize {}", deepest.display()))?;
    if !canon.starts_with(&canon_home) {
        return Err(format!(
            "{} resolves outside the knockd home",
            target.display()
        ));
    }
    Ok(())
}

fn derive_callback(primary: &str, label: &str) -> R<String> {
    let mut u = url::Url::parse(primary).ctx("callback_url")?;
    u.set_path(&format!("/knock/{label}"));
    u.set_query(None);
    Ok(u.to_string())
}

/// All inboxes, primary first, plus `(label, error)` for extra inboxes that
/// are unusable. A bad extra never affects the primary. No I/O.
fn inboxes_split(home: &Path, cfg: &Config) -> (Vec<Inbox>, Vec<(String, String)>) {
    let mut out = vec![Inbox {
        label: cfg.label.clone(),
        callback_url: cfg.callback_url.clone(),
        secret_path: home.join("secret.txt"),
        spool: home.join("spool"),
        primary: true,
        on_knock: cfg.on_knock.clone(),
        poll: cfg.poll.clone(),
    }];
    let mut bad = Vec::new();
    for x in &cfg.inboxes {
        let built = (|| -> R<Inbox> {
            if !valid_label(&x.label) {
                return Err(format!("invalid inbox label {:?} (letters, digits, _ -, inner dots; no reserved names)", x.label));
            }
            if out.iter().any(|i| i.label.eq_ignore_ascii_case(&x.label)) {
                return Err(format!(
                    "duplicate inbox label {} (labels are case-insensitive)",
                    x.label
                ));
            }
            let callback_url = match &x.callback_url {
                Some(u) => {
                    let p = url::Url::parse(u).ctx("callback_url")?;
                    if p.path() != format!("/knock/{}", x.label) {
                        return Err(format!("callback_url path must be /knock/{}", x.label));
                    }
                    u.clone()
                }
                None => derive_callback(&cfg.callback_url, &x.label)?,
            };
            let dir = home.join("inboxes").join(&x.label);
            let secret_path = match x.secret_file.as_deref() {
                Some(p) => resolve_path(home, p)?,
                None => dir.join("secret.txt"),
            };
            let spool = match x.spool_dir.as_deref() {
                Some(p) => resolve_path(home, p)?,
                None => dir.join("spool"),
            };
            confine(home, &secret_path)?;
            confine(home, &spool)?;
            // launch state (listeners, request, audit) lives in the spool's parent
            confine(home, spool.parent().unwrap_or(Path::new("/")))?;
            Ok(Inbox {
                label: x.label.clone(),
                callback_url,
                secret_path,
                spool,
                primary: false,
                on_knock: x.on_knock.clone(),
                poll: x.poll.clone(),
            })
        })();
        match built {
            Ok(ib) => out.push(ib),
            Err(e) => bad.push((x.label.clone(), e)),
        }
    }
    (out, bad)
}

/// The usable inboxes (primary first).
fn inboxes_of(home: &Path, cfg: &Config) -> R<Vec<Inbox>> {
    Ok(inboxes_split(home, cfg).0)
}

fn find_inbox<'a>(list: &'a [Inbox], label: Option<&str>) -> R<&'a Inbox> {
    // (a broken inbox is not in `list`; `unknown` below points at `status`)
    match label {
        None => Ok(&list[0]),
        Some(l) => list
            .iter()
            .find(|i| i.label == l)
            .ok_or_else(|| format!("unknown inbox label {l} (see `knockd status`)")),
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Tokens {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    expires_at: u64,
    #[serde(default)]
    scope: Option<String>,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else {
        usage();
        std::process::exit(2);
    };
    let opts = parse_opts(&args[1..]);
    let home = home_dir(&opts);
    let result = match cmd.as_str() {
        "--version" | "-V" => {
            println!(
                "knockd {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("BUILD_REVISION")
            );
            Ok(())
        }
        "init" => cmd_init(&home, &opts),
        "login" => cmd_login(&home, &opts),
        "serve" => cmd_serve(&home, &opts),
        "claim" => cmd_claim(&home, &opts),
        "doctor" => cmd_doctor(&home, &opts),
        "subscribe" => cmd_subscribe(&home),
        "wait" => cmd_wait(&home, &opts),
        "status" => cmd_status(&home),
        "inbox" => cmd_inbox(&home, &args[1..], &opts),
        "launch" => cmd_launch(&home, &opts),
        "release" => cmd_release(&home, &opts),
        "test-deliver" => cmd_test_deliver(&home, &opts),
        "help" | "-h" | "--help" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("knockd: unknown command {other}");
            usage();
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("knockd: error: {e}");
        std::process::exit(1);
    }
}

fn usage() {
    eprintln!(
        "knockd {}\n\
         usage: knockd <command> [--home DIR] [options]\n\
         \n  --version | -V   (print the package version and source commit)\
         \n  init --label L --callback https://host/path [--server URL] [--listen ADDR]\
         \n  login [--port 8791] [--scope \"knock.send offline_access\"]\
         \n  serve [--no-subscribe]\
         \n  claim [--label L]   (claim labels with the stored token; never opens a browser)\
         \n  doctor [--label L]   (probe that each callback URL reaches this knockd)\
         \n  subscribe\
         \n  wait [--label L] [--timeout SECS] [--peek]\
         \n  status\
         \n  launch --label L   (user-context runner for an on_knock launch request)\
         \n  release --label L   (give up the listener hold after a knock)\
         \n  inbox add LABEL [--callback URL] [--local] | inbox list\
         \n  test-deliver [--label L] [--from FROM_LABEL] [--message TEXT]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_opts(args: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(key) = args[i].strip_prefix("--") {
            let next_is_value = args
                .get(i + 1)
                .map(|n| !n.starts_with("--"))
                .unwrap_or(false);
            if next_is_value {
                out.insert(key.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                out.insert(key.to_string(), "true".to_string());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn home_dir(opts: &HashMap<String, String>) -> PathBuf {
    if let Some(h) = opts.get("home") {
        return PathBuf::from(h);
    }
    if let Ok(h) = std::env::var("KNOCKD_HOME") {
        return PathBuf::from(h);
    }
    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".knockd")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log(home: &Path, msg: &str) {
    let line = format!("[{}] {msg}", now());
    eprintln!("{line}");
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(home.join("knockd.log"))
    {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

fn write_atomic(path: &Path, data: &[u8]) -> R<()> {
    let uniq: String = rand_bytes(6).iter().map(|b| format!("{b:02x}")).collect();
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{}.{uniq}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    {
        use std::io::Write;
        // Everything written here (config, tokens, secrets, state) is private:
        // created 0600 on unix from the start; no-op mode on Windows.
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).ctx(&format!("write {}", tmp.display()))?;
        f.write_all(data).ctx(&format!("write {}", tmp.display()))?;
    }
    fs::rename(&tmp, path).ctx(&format!("rename to {}", path.display()))
}

/// Best effort owner-only permissions (unix; on Windows the files inherit
/// the ACL of the user's profile directory).
fn restrict(path: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(
            path,
            fs::Permissions::from_mode(if dir { 0o700 } else { 0o600 }),
        );
    }
    #[cfg(not(unix))]
    let _ = (path, dir);
}

/// create_dir_all that creates every new directory 0700 on unix.
fn mkdir_private(path: &Path) -> R<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path).ctx(&format!("create {}", path.display()))
}

/// The one way runtime directories are created: refuses to use (or create
/// inside) a symlink/junction/reparse point, and re-checks after creating.
fn ensure_dir_safe(path: &Path) -> R<()> {
    let check = |p: &Path| -> R<()> {
        let md = fs::symlink_metadata(p).ctx(&format!("stat {}", p.display()))?;
        if is_reparse(&md) || !md.is_dir() {
            return Err(format!(
                "{} is not a plain directory (link or file); refusing to use it",
                p.display()
            ));
        }
        Ok(())
    };
    if fs::symlink_metadata(path).is_ok() {
        return check(path);
    }
    if let Some(parent) = path.parent() {
        if let Ok(md) = fs::symlink_metadata(parent) {
            if is_reparse(&md) {
                return Err(format!(
                    "{} is a link; refusing to create inside it",
                    parent.display()
                ));
            }
        }
    }
    mkdir_private(path)?;
    check(path)
}

fn ensure_dirs(spool: &Path) -> R<()> {
    ensure_dir_safe(spool)?;
    for d in ["new", "done", "tmp"] {
        ensure_dir_safe(&spool.join(d))?;
    }
    restrict(spool, true);
    Ok(())
}

fn load_config(home: &Path) -> R<Config> {
    let raw = fs::read(home.join("config.json"))
        .map_err(|_| format!("no config in {}; run `knockd init` first", home.display()))?;
    serde_json::from_slice(&raw).ctx("parse config.json")
}

fn save_config(home: &Path, cfg: &Config) -> R<()> {
    write_atomic(
        &home.join("config.json"),
        &serde_json::to_vec_pretty(cfg).unwrap(),
    )
}

/// Locked load-modify-save of config.json (serve's subscribe and
/// `inbox add` / `login` / `init` may run concurrently).
fn update_config<T>(home: &Path, f: impl FnOnce(&mut Config) -> R<T>) -> R<T> {
    let _lock = Lock::acquire(home, "config.lock")?;
    let mut cfg = load_config(home)?;
    let out = f(&mut cfg)?;
    save_config(home, &cfg)?;
    Ok(out)
}

fn load_secret(path: &Path) -> R<(String, Vec<u8>)> {
    let raw = fs::read_to_string(path).ctx(&format!(
        "read {} (run `knockd init` / `knockd inbox add`)",
        path.display()
    ))?;
    let raw = raw.trim().to_string();
    let bytes = stoa_wire::decode_whsec_secret(&raw).map_err(|e| format!("secret file: {e}"))?;
    Ok((raw, bytes))
}

fn load_tokens(home: &Path) -> R<Tokens> {
    let raw = fs::read(home.join("tokens.json"))
        .map_err(|_| "not signed in; run `knockd login`".to_string())?;
    serde_json::from_slice(&raw).ctx("parse tokens.json")
}

fn save_tokens(home: &Path, t: &Tokens) -> R<()> {
    write_atomic(
        &home.join("tokens.json"),
        &serde_json::to_vec_pretty(t).unwrap(),
    )
}

// ---------------------------------------------------------------- init

fn cmd_init(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let label = opts.get("label").ok_or("--label required")?.clone();
    let callback = opts.get("callback").ok_or("--callback required")?.clone();
    let cb = url::Url::parse(&callback).ctx("--callback")?;
    let loopback = matches!(cb.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    if cb.scheme() != "https" && !(cb.scheme() == "http" && loopback) {
        return Err("--callback must be https (http only on loopback)".into());
    }
    // No built-in default server: pass --server the first time; re-running
    // init keeps the configured one.
    let server = opts
        .get("server")
        .cloned()
        .or_else(|| {
            load_config(home)
                .ok()
                .map(|c| c.server)
                .filter(|s| !s.is_empty())
        })
        .ok_or("--server required (the base URL of your stoa server)")?
        .trim_end_matches('/')
        .to_string();
    let listen = opts
        .get("listen")
        .cloned()
        .unwrap_or_else(|| DEFAULT_LISTEN.into());

    mkdir_private(home)?;
    restrict(home, true);
    ensure_dirs(&home.join("spool"))?;
    {
        let _lock = Lock::acquire(home, "config.lock")?;
        let mut cfg = load_config(home).unwrap_or_default();
        if cfg.server != server {
            // A different server invalidates the OAuth client registration.
            cfg.client_id = None;
            cfg.redirect_uri = None;
        }
        cfg.server = server;
        cfg.label = label;
        cfg.callback_url = callback;
        cfg.listen = listen;
        save_config(home, &cfg)?;
    }

    let secret_path = home.join("secret.txt");
    if !secret_path.exists() {
        let secret = stoa_wire::encode_whsec_secret(&rand_bytes(32));
        write_atomic(&secret_path, secret.as_bytes())?;
        restrict(&secret_path, false);
        println!("generated signing secret in {}", secret_path.display());
    }
    println!("config written to {}", home.join("config.json").display());
    Ok(())
}

// ---------------------------------------------------------------- HTTP

fn agent() -> R<ureq::Agent> {
    tls_agent(Duration::from_secs(30))
}

fn tls_agent(timeout: Duration) -> R<ureq::Agent> {
    let tls = native_tls::TlsConnector::new().ctx("tls init")?;
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .timeout(timeout)
        .user_agent(concat!("knockd/", env!("CARGO_PKG_VERSION")))
        .build())
}

fn read_resp(r: Result<ureq::Response, ureq::Error>) -> R<ureq::Response> {
    match r {
        Ok(resp) => Ok(resp),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code}: {}", truncate(&body, 600)))
        }
        Err(e) => Err(e.to_string()),
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        let mut end = n;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    }
}

fn post_form(ag: &ureq::Agent, url: &str, form: &[(&str, &str)]) -> R<Value> {
    let resp = read_resp(ag.post(url).send_form(form))?;
    resp.into_json().ctx("parse response")
}

fn post_json(ag: &ureq::Agent, url: &str, body: Value) -> R<Value> {
    let resp = read_resp(ag.post(url).send_json(body))?;
    resp.into_json().ctx("parse response")
}

// ---------------------------------------------------------------- OAuth

fn tokens_from(v: &Value, old_refresh: Option<String>) -> R<Tokens> {
    let access = v["access_token"]
        .as_str()
        .ok_or("token response has no access_token")?;
    let expires_in = v["expires_in"].as_u64().unwrap_or(300);
    Ok(Tokens {
        access_token: access.to_string(),
        refresh_token: v["refresh_token"]
            .as_str()
            .map(String::from)
            .or(old_refresh),
        expires_at: now() + expires_in,
        scope: v["scope"].as_str().map(String::from),
    })
}

/// Cross-process lock (token refresh, config updates): refresh tokens rotate on use,
/// so two concurrent refreshes would lock one process out.
struct Lock(PathBuf);
impl Lock {
    fn acquire(home: &Path, name: &str) -> R<Lock> {
        let path = home.join(name);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Lock(path)),
                Err(_) => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|age| age > Duration::from_secs(60))
                        .unwrap_or(false);
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() > deadline {
                        return Err("timed out waiting for lock file".into());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn access_token(home: &Path, cfg: &Config) -> R<String> {
    let _lock = Lock::acquire(home, "tokens.lock")?;
    let t = load_tokens(home)?;
    if t.expires_at > now() + 60 {
        return Ok(t.access_token);
    }
    let refresh = t
        .refresh_token
        .clone()
        .ok_or("access token expired and no refresh token; run `knockd login`")?;
    let client_id = cfg
        .client_id
        .clone()
        .ok_or("no client_id; run `knockd login`")?;
    let resource = format!("{}/mcp", cfg.server);
    let v = post_form(
        &agent()?,
        &format!("{}/token", cfg.server),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
            ("resource", &resource),
        ],
    )
    .map_err(|e| format!("token refresh failed ({e}); run `knockd login`"))?;
    let nt = tokens_from(&v, Some(refresh))?;
    save_tokens(home, &nt)?;
    Ok(nt.access_token)
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn html(req: tiny_http::Request, code: u16, body: &str) {
    let page = format!(
        "<!doctype html><meta charset=utf-8><title>knockd</title>\
         <body style=\"font-family:sans-serif;margin:3em\"><p>{body}</p></body>"
    );
    let header =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
            .unwrap();
    let _ = req.respond(
        tiny_http::Response::from_string(page)
            .with_status_code(code)
            .with_header(header),
    );
}

fn cmd_login(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let mut cfg = load_config(home)?;
    let port: u16 = match opts.get("port") {
        Some(p) => p.parse().ctx("--port")?,
        None => DEFAULT_REDIRECT_PORT,
    };
    let scope = opts
        .get("scope")
        .cloned()
        .unwrap_or_else(|| DEFAULT_SCOPE.into());
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let resource = format!("{}/mcp", cfg.server);
    let ag = agent()?;

    if cfg.client_id.is_none() || cfg.redirect_uri.as_deref() != Some(redirect.as_str()) {
        let v = post_json(
            &ag,
            &format!("{}/register", cfg.server),
            json!({
                "client_name": "knockd",
                "redirect_uris": [redirect],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            }),
        )
        .map_err(|e| format!("client registration failed: {e}"))?;
        let cid = v["client_id"]
            .as_str()
            .ok_or("registration returned no client_id")?
            .to_string();
        cfg.client_id = Some(cid.clone());
        cfg.redirect_uri = Some(redirect.clone());
        update_config(home, |c| {
            c.client_id = Some(cid);
            c.redirect_uri = Some(redirect.clone());
            Ok(())
        })?;
        println!(
            "registered OAuth client {}",
            cfg.client_id.as_deref().unwrap_or("")
        );
    }
    let client_id = cfg.client_id.clone().unwrap();

    let verifier = URL_SAFE_NO_PAD.encode(rand_bytes(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = URL_SAFE_NO_PAD.encode(rand_bytes(16));
    let mut auth_url =
        url::Url::parse(&format!("{}/authorize", cfg.server)).ctx("authorize url")?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect)
        .append_pair("scope", &scope)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", &resource);

    let listener = tiny_http::Server::http(("127.0.0.1", port))
        .map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    println!(
        "Approve knockd in your browser (opening it now). If it doesn't open, visit:\n{auth_url}"
    );
    open_browser(auth_url.as_str());

    let deadline = Instant::now() + Duration::from_secs(300);
    let code = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for the browser sign-in".into());
        }
        let Some(req) = listener.recv_timeout(remaining).ctx("callback listener")? else {
            continue;
        };
        let full = format!("http://127.0.0.1{}", req.url());
        let Ok(u) = url::Url::parse(&full) else {
            html(req, 400, "bad request");
            continue;
        };
        if u.path() != "/callback" {
            html(req, 404, "not found");
            continue;
        }
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        if let Some(err) = q.get("error") {
            html(
                req,
                400,
                "knockd sign-in was not approved. You can close this tab.",
            );
            return Err(format!("authorization failed: {err}"));
        }
        if q.get("state") != Some(&state) {
            html(req, 400, "state mismatch");
            continue;
        }
        let Some(c) = q.get("code").cloned() else {
            html(req, 400, "missing code");
            continue;
        };
        html(req, 200, "knockd is signed in. You can close this tab.");
        break c;
    };

    let v = post_form(
        &ag,
        &format!("{}/token", cfg.server),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("client_id", &client_id),
            ("code_verifier", &verifier),
            ("resource", &resource),
        ],
    )
    .map_err(|e| format!("token exchange failed: {e}"))?;
    let tokens = tokens_from(&v, None)?;
    println!(
        "signed in; granted scope: {}",
        tokens.scope.as_deref().unwrap_or("(not reported)")
    );
    save_tokens(home, &tokens)?;

    report_failures(claim_labels(home, &cfg, None))
}

/// Claim labels (backend `mcp-events`) with the stored token: HTTP only,
/// never a browser. Returns the per-inbox failures.
/// The server backend a label is claimed with: `inbox` for a polling
/// inbox (knocks are stored for `knock.inbox`), `mcp-events` otherwise.
fn backend_of(ib: &Inbox) -> &'static str {
    if ib.poll.is_some() {
        "inbox"
    } else {
        "mcp-events"
    }
}

fn claim_labels(home: &Path, cfg: &Config, only: Option<&str>) -> Vec<(String, String)> {
    let (list, mut errors) = inboxes_split(home, cfg);
    for ib in list
        .into_iter()
        .filter(|i| only.is_none_or(|o| i.label == o))
    {
        let backend = backend_of(&ib);
        match call_tool(
            home,
            cfg,
            "knock.register_subscriber",
            json!({"label": ib.label, "backend": backend}),
        ) {
            Ok(r) => println!("label {} claimed with backend {backend}: {r}", ib.label),
            Err(e) => errors.push((ib.label, e)),
        }
    }
    errors
}

/// Headless commands need the token a previous `knockd login` stored. Fail
/// with one clear message instead of trying to sign in.
fn require_session(home: &Path, cfg: &Config) -> R<()> {
    load_tokens(home)?;
    if cfg.client_id.is_none() {
        return Err("no client_id; run `knockd login`".into());
    }
    Ok(())
}

fn cmd_claim(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    require_session(home, &cfg)?;
    let only = opts.get("label").map(String::as_str);
    if let Some(l) = only {
        find_inbox(&inboxes_of(home, &cfg)?, Some(l))?;
    }
    report_failures(claim_labels(home, &cfg, only))
}

// ---------------------------------------------------------------- MCP

fn parse_sse(text: &str) -> R<Value> {
    let mut last = None;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                if v.get("result").is_some() || v.get("error").is_some() {
                    last = Some(v);
                }
            }
        }
    }
    last.ok_or_else(|| "no JSON-RPC response in event stream".to_string())
}

fn mcp_request(home: &Path, cfg: &Config, method: &str, params: Value) -> R<Value> {
    let ag = agent()?;
    let url = format!("{}/mcp", cfg.server);
    let token = access_token(home, cfg)?;
    let send = |sid: Option<&str>, body: &Value| -> R<(Value, Option<String>)> {
        let mut rq = ag
            .post(&url)
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/json, text/event-stream")
            .set("MCP-Protocol-Version", PROTOCOL_VERSION);
        if let Some(s) = sid {
            rq = rq.set("Mcp-Session-Id", s);
        }
        let resp = read_resp(rq.send_json(body.clone()))?;
        let sid = resp.header("mcp-session-id").map(String::from);
        let ct = resp.content_type().to_string();
        let text = resp.into_string().ctx("read MCP response")?;
        let v = if ct.contains("event-stream") {
            parse_sse(&text)?
        } else if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).ctx("parse MCP response")?
        };
        Ok((v, sid))
    };
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let (v, _) = send(None, &body)?;
    let needs_init = v
        .get("error")
        .map(|e| e.to_string().to_lowercase().contains("initializ"))
        .unwrap_or(false);
    if !needs_init {
        return rpc_result(v);
    }
    // Stateful server: do the handshake, then retry on the session.
    let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "knockd", "version": env!("CARGO_PKG_VERSION")}
    }});
    let (iv, sid) = send(None, &init)?;
    if let Some(e) = iv.get("error") {
        return Err(format!("initialize failed: {e}"));
    }
    let _ = send(
        sid.as_deref(),
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
    let (v2, _) = send(sid.as_deref(), &body)?;
    rpc_result(v2)
}

fn rpc_result(v: Value) -> R<Value> {
    if let Some(e) = v.get("error") {
        return Err(format!("rpc error: {e}"));
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

fn call_tool(home: &Path, cfg: &Config, name: &str, arguments: Value) -> R<String> {
    let result = mcp_request(
        home,
        cfg,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )?;
    let text: Vec<String> = result["content"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c["text"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let text = if text.is_empty() {
        result.to_string()
    } else {
        text.join("\n")
    };
    if result["isError"].as_bool().unwrap_or(false) {
        return Err(format!("{name} failed: {text}"));
    }
    Ok(text)
}

/// Print every per-inbox failure and turn them into one non-zero exit.
fn report_failures(errors: Vec<(String, String)>) -> R<()> {
    if errors.is_empty() {
        return Ok(());
    }
    for (l, e) in &errors {
        eprintln!("knockd: inbox {l}: {e}");
    }
    Err(format!("{} inbox(es) failed", errors.len()))
}

fn subscribe(home: &Path, cfg: &Config, ib: &Inbox) -> R<Value> {
    let (secret, _) = load_secret(&ib.secret_path)?;
    let res = mcp_request(
        home,
        cfg,
        "events/subscribe",
        json!({
            "name": "knock.message",
            "arguments": {"label": ib.label},
            "delivery": {"mode": "webhook", "url": ib.callback_url, "secret": secret},
            "cursor": null,
            "ttlMs": null,
        }),
    )?;
    if let Some(id) = res["id"].as_str() {
        update_config(home, |c| {
            if ib.primary {
                c.subscription_id = Some(id.to_string());
            } else if let Some(x) = c.inboxes.iter_mut().find(|x| x.label == ib.label) {
                x.subscription_id = Some(id.to_string());
            }
            Ok(())
        })?;
    }
    Ok(res)
}

fn cmd_subscribe(home: &Path) -> R<()> {
    let cfg = load_config(home)?;
    require_session(home, &cfg)?;
    let (list, mut errors) = inboxes_split(home, &cfg);
    for ib in list {
        if ib.poll.is_some() {
            println!("{} polls the server; no subscription", ib.label);
            continue;
        }
        match subscribe(home, &cfg, &ib) {
            Ok(res) => println!("subscribed {}: {res}", ib.label),
            Err(e) => errors.push((ib.label, e)),
        }
    }
    report_failures(errors)
}

// ---------------------------------------------------------------- serve

fn safe_name(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(96)
        .collect()
}

/// Returns Ok(true) if newly spooled, Ok(false) if a duplicate.
fn spool(dir: &Path, event_id: &str, v: &Value) -> R<bool> {
    let name = safe_name(event_id);
    if name.is_empty() {
        return Err("empty event id".into());
    }
    let file = format!("{name}.json");
    let new_path = dir.join("new").join(&file);
    if new_path.exists() || dir.join("done").join(&file).exists() {
        return Ok(false);
    }
    let tmp = dir.join("tmp").join(&file);
    fs::write(&tmp, serde_json::to_vec(v).unwrap()).ctx("write spool tmp")?;
    fs::rename(&tmp, &new_path).ctx("move into new")?;
    Ok(true)
}

/// An inbox with its secret loaded, plus its legacy URL path (primary only).
struct Route {
    inbox: Inbox,
    secret: Vec<u8>,
    legacy_path: Option<String>,
}

/// Routes for every usable inbox. A broken extra inbox is logged and
/// skipped; a broken primary is fatal.
fn build_routes(home: &Path, cfg: &Config) -> R<Vec<Route>> {
    let (list, bad) = inboxes_split(home, cfg);
    for (l, e) in &bad {
        log(home, &format!("skipping inbox {l}: {e}"));
    }
    let mut routes = Vec::new();
    for ib in list {
        let built = (|| -> R<Route> {
            confine(home, &ib.secret_path)?;
            confine(home, &ib.spool)?;
            let (_, secret) = load_secret(&ib.secret_path)?;
            let legacy_path = if ib.primary {
                Some(
                    url::Url::parse(&ib.callback_url)
                        .ctx("callback_url")?
                        .path()
                        .to_string(),
                )
            } else {
                None
            };
            ensure_dirs(&ib.spool)?;
            confine(home, &ib.spool)?; // re-check after creating
            if let Some(p) = &ib.poll {
                p.validate()?;
            }
            Ok(Route {
                inbox: ib.clone(),
                secret,
                legacy_path,
            })
        })();
        match built {
            Ok(r) => routes.push(r),
            Err(e) if ib.primary => return Err(e),
            Err(e) => log(home, &format!("skipping inbox {}: {e}", ib.label)),
        }
    }
    Ok(routes)
}

/// Which route does this URL path address? `/knock/<label>` for any inbox;
/// the primary's configured callback path keeps working too.
/// `Err(())` means no such inbox.
fn route_for<'a>(routes: &'a [Route], url_path: &str) -> Result<&'a Route, ()> {
    if let Some(label) = url_path.strip_prefix("/knock/") {
        if let Some(r) = routes.iter().find(|r| r.inbox.label == label) {
            return Ok(r);
        }
    }
    routes
        .iter()
        .find(|r| r.legacy_path.as_deref() == Some(url_path))
        .ok_or(())
}

fn handle(
    home: &Path,
    routes: &[Route],
    is_post: bool,
    url: &str,
    header: &dyn Fn(&str) -> Option<String>,
    body: &[u8],
) -> (u16, Value) {
    let url_path = url.split('?').next().unwrap_or("");
    if !is_post && url_path == "/healthz" {
        return (200, json!({"ok": true}));
    }
    if !is_post {
        return (404, json!({"error": "not found"}));
    }
    let Ok(route) = route_for(routes, url_path) else {
        return (404, json!({"error": "not found"}));
    };
    let label = &route.inbox.label;
    let (Some(id), Some(ts), Some(sig)) = (
        header(stoa_wire::HEADER_ID),
        header(stoa_wire::HEADER_TIMESTAMP),
        header(stoa_wire::HEADER_SIGNATURE),
    ) else {
        return (401, json!({"error": "missing webhook signature headers"}));
    };
    let Ok(ts_n) = ts.parse::<i64>() else {
        return (401, json!({"error": "bad webhook-timestamp"}));
    };
    if !stoa_wire::timestamp_fresh(now() as i64, ts_n) {
        return (401, json!({"error": "stale webhook-timestamp"}));
    }
    if !verify(&route.secret, &id, ts_n, body, &sig) {
        log(home, &format!("rejected {id} for {label}: bad signature"));
        return (401, json!({"error": "bad signature"}));
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, json!({"error": "body is not JSON"})),
    };
    if v["type"] == "verification" {
        log(
            home,
            &format!("answered subscription verification challenge for {label}"),
        );
        return (200, json!({"challenge": v["challenge"]}));
    }
    if let Some(p) = &route.inbox.on_knock {
        if !launch::is_member(p, &v) {
            log(
                home,
                &format!(
                    "rejected {id} for {label}: sender label {:?} is not in on_knock.members (config.json); add the exact from.label to allow it",
                    launch::from_label(&v)
                ),
            );
            return (403, json!({"error": "sender not allowed for this inbox"}));
        }
    }
    let event_id = v["eventId"].as_str().map(String::from).unwrap_or(id);
    match spool(&route.inbox.spool, &event_id, &v) {
        Ok(true) => {
            log(
                home,
                &format!("received {event_id} for {label} from {}", v["data"]["from"]),
            );
            (200, json!({}))
        }
        Ok(false) => {
            log(home, &format!("duplicate {event_id} for {label} ignored"));
            (200, json!({}))
        }
        Err(e) => {
            log(home, &format!("spool failed for {event_id} ({label}): {e}"));
            (500, json!({"error": "spool failed"}))
        }
    }
}

/// The routes `serve` answers with; `watch_config` swaps them when the
/// config file changes.
type SharedRoutes = Arc<std::sync::RwLock<Vec<Route>>>;

fn read_routes(shared: &SharedRoutes) -> std::sync::RwLockReadGuard<'_, Vec<Route>> {
    shared.read().unwrap_or_else(|e| e.into_inner())
}

/// Hot reload: poll `config.json` and rebuild the routes when its bytes
/// change, so a label added while `serve` runs is answered without a restart.
/// Spool and subscriptions live on disk and the HTTP listener is untouched, so
/// both survive a reload. A config that no longer parses or whose primary
/// inbox is unusable is logged and the current routes stay in force. Polling a
/// file the user owns adds no network-reachable control surface.
fn watch_config(home: PathBuf, shared: SharedRoutes, listen: String, mut last: Vec<u8>) {
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let Ok(raw) = fs::read(home.join("config.json")) else {
            continue;
        };
        if raw == last {
            continue;
        }
        last = raw.clone();
        let cfg: Config = match serde_json::from_slice(&raw) {
            Ok(c) => c,
            Err(e) => {
                log(&home, &format!("config reload skipped, parse error: {e}"));
                continue;
            }
        };
        if cfg.listen != listen {
            log(
                &home,
                "config reload: `listen` changed; restart serve to apply it",
            );
        }
        match build_routes(&home, &cfg) {
            Ok(new) => {
                let labels = |r: &[Route]| -> Vec<String> {
                    r.iter().map(|x| x.inbox.label.clone()).collect()
                };
                let old_labels = labels(&read_routes(&shared));
                let new_labels = labels(&new);
                if old_labels != new_labels {
                    log(
                        &home,
                        &format!(
                            "config reloaded: inboxes {new_labels:?} (run `knockd inbox add <label>` to claim and subscribe a new one)"
                        ),
                    );
                }
                *shared.write().unwrap_or_else(|e| e.into_inner()) = new;
            }
            Err(e) => log(
                &home,
                &format!("config reload failed, keeping the current routes: {e}"),
            ),
        }
    }
}

fn cmd_serve(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    launch::set_serve_start(now());
    let raw_config = fs::read(home.join("config.json")).unwrap_or_default();
    let cfg = load_config(home)?;
    let routes = build_routes(home, &cfg)?;
    let server = tiny_http::Server::http(cfg.listen.as_str())
        .map_err(|e| format!("bind {}: {e}", cfg.listen))?;
    let labels: Vec<&str> = routes.iter().map(|r| r.inbox.label.as_str()).collect();
    log(
        home,
        &format!(
            "knockd serve: listening on {} for inboxes {labels:?} (POST /knock/<label>)",
            cfg.listen
        ),
    );

    if !opts.contains_key("no-subscribe") {
        let (h, c) = (home.to_path_buf(), cfg.clone());
        let inboxes: Vec<Inbox> = routes
            .iter()
            .filter(|r| r.inbox.poll.is_none())
            .map(|r| r.inbox.clone())
            .collect();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            for ib in inboxes {
                match subscribe(&h, &c, &ib) {
                    Ok(v) => log(&h, &format!("subscription active for {}: {v}", ib.label)),
                    Err(e) => log(
                        &h,
                        &format!("subscribe failed for {} (an existing subscription keeps delivering): {e}", ib.label),
                    ),
                }
            }
        });
    }

    let shared: SharedRoutes = Arc::new(std::sync::RwLock::new(routes));
    {
        let (h, s, l) = (home.to_path_buf(), shared.clone(), cfg.listen.clone());
        std::thread::spawn(move || watch_config(h, s, l, raw_config));
    }
    {
        let h = home.to_path_buf();
        let shared = shared.clone();
        std::thread::spawn(move || {
            let mut retry_at: HashMap<String, Instant> = HashMap::new();
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let profiled: Vec<Inbox> = read_routes(&shared)
                    .iter()
                    .filter(|r| r.inbox.on_knock.is_some())
                    .map(|r| r.inbox.clone())
                    .collect();
                for ib in &profiled {
                    if retry_at
                        .get(&ib.label)
                        .map(|t| Instant::now() < *t)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let trig = |i: &Inbox, p: &OnKnock| launch::real_trigger(&h, i, p);
                    if let Err(e) = launch::try_launch(&h, ib, &trig, now()) {
                        log(&h, &format!("launch for {} failed: {e}", ib.label));
                        retry_at.insert(ib.label.clone(), Instant::now() + Duration::from_secs(30));
                    }
                }
            }
        });
    }

    {
        // One poll loop per polling label, started as labels appear (a
        // config reload can add one) and kept for the life of serve.
        let (h, s) = (home.to_path_buf(), shared.clone());
        std::thread::spawn(move || {
            let mut started: HashSet<String> = HashSet::new();
            loop {
                let polled: Vec<String> = read_routes(&s)
                    .iter()
                    .filter(|r| r.inbox.poll.is_some())
                    .map(|r| r.inbox.label.clone())
                    .collect();
                for label in polled {
                    if started.insert(label.clone()) {
                        let (h, s) = (h.clone(), s.clone());
                        std::thread::spawn(move || poll_loop(h, s, label));
                    }
                }
                std::thread::sleep(Duration::from_secs(POLL_RECHECK_SECS));
            }
        });
    }

    let json_header =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    for mut req in server.incoming_requests() {
        let is_post = *req.method() == tiny_http::Method::Post;
        let url = req.url().to_string();
        let mut body = Vec::new();
        let (code, resp) = if is_post
            && req
                .as_reader()
                .take(MAX_BODY + 1)
                .read_to_end(&mut body)
                .is_err()
        {
            (400, json!({"error": "unreadable body"}))
        } else if body.len() as u64 > MAX_BODY {
            (413, json!({"error": "body too large"}))
        } else {
            let headers: Vec<(String, String)> = req
                .headers()
                .iter()
                .map(|h| {
                    (
                        h.field.as_str().to_string().to_lowercase(),
                        h.value.as_str().to_string(),
                    )
                })
                .collect();
            let lookup = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            handle(home, &read_routes(&shared), is_post, &url, &lookup, &body)
        };
        let _ = req.respond(
            tiny_http::Response::from_string(resp.to_string())
                .with_status_code(code)
                .with_header(json_header.clone()),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- poll

/// Most knocks fetched per poll. A full batch is followed by another poll
/// at once.
const POLL_BATCH: i64 = 50;
/// How often a poll loop re-reads the routes (a label may have been removed
/// or switched to polling by a config reload).
const POLL_RECHECK_SECS: u64 = 5;

/// The wait after a poll. A productive poll (knocks arrived) resets to the
/// base interval; an empty or failed one doubles the current wait, capped at
/// `max_backoff_secs`.
fn next_wait(current: u64, p: &Poll, productive: bool) -> u64 {
    if productive {
        return p.interval_secs;
    }
    current
        .max(p.interval_secs)
        .saturating_mul(2)
        .min(p.max_backoff_secs)
        .max(p.interval_secs)
}

/// One poll of an inbox: list its unread knocks, spool each one, then
/// acknowledge the ids. A crash between spooling and acknowledging
/// redelivers the knock next time, and `spool` recognises it, so it is never
/// spooled twice. Returns (newly spooled, poll again at once).
fn poll_once(home: &Path, cfg: &Config, ib: &Inbox) -> R<(usize, bool)> {
    ensure_dirs(&ib.spool)?;
    let listed = call_tool(
        home,
        cfg,
        "knock.inbox",
        json!({"label": ib.label, "limit": POLL_BATCH}),
    )?;
    let listed: Value = serde_json::from_str(&listed).ctx("knock.inbox reply")?;
    let messages = listed["messages"].as_array().cloned().unwrap_or_default();
    let mut handled = Vec::with_capacity(messages.len());
    let mut fresh = 0;
    for m in &messages {
        // A malformed row is skipped (and left unread) so it cannot block
        // the knocks behind it.
        let Some(id) = m["event_id"].as_str().filter(|i| !safe_name(i).is_empty()) else {
            log(
                home,
                &format!(
                    "poll {}: skipped a knock without a usable event_id",
                    ib.label
                ),
            );
            continue;
        };
        // The same shape a webhook delivery has, so `wait`, `launch` and
        // `members` treat both the same.
        let body = json!({
            "eventId": id,
            "name": "knock.message",
            "timestamp": m["received_at"].to_string(),
            "data": m["envelope"],
            "cursor": null,
        });
        if spool(&ib.spool, id, &body)? {
            fresh += 1;
        }
        handled.push(id.to_string());
    }
    if !handled.is_empty() {
        call_tool(
            home,
            cfg,
            "knock.inbox",
            json!({"label": ib.label, "ack": handled, "limit": 1}),
        )?;
    }
    // Poll again at once only after a full batch that held something new, so
    // a server that keeps offering the same rows cannot cause a tight loop.
    Ok((fresh, fresh > 0 && messages.len() as i64 >= POLL_BATCH))
}

/// The poll loop of one label, run by `serve` for the life of the process.
/// Settings come from the live routes, so a config reload applies on the
/// next poll; a label that is no longer polled idles until it is again.
fn poll_loop(home: PathBuf, shared: SharedRoutes, label: String) {
    let mut wait = 0;
    loop {
        let found = read_routes(&shared)
            .iter()
            .find(|r| r.inbox.label == label)
            .and_then(|r| Some((r.inbox.clone(), r.inbox.poll.clone()?)));
        let Some((ib, p)) = found else {
            std::thread::sleep(Duration::from_secs(POLL_RECHECK_SECS));
            continue;
        };
        let (productive, more) =
            match load_config(&home).and_then(|cfg| poll_once(&home, &cfg, &ib)) {
                Ok((fresh, more)) => {
                    if fresh > 0 {
                        log(&home, &format!("polled {label}: {fresh} new knock(s)"));
                    }
                    (fresh > 0, more)
                }
                Err(e) => {
                    log(&home, &format!("poll {label} failed: {e}"));
                    (false, false)
                }
            };
        wait = next_wait(wait, &p, productive);
        if more {
            continue;
        }
        std::thread::sleep(Duration::from_secs(wait));
    }
}

// ---------------------------------------------------------------- wait

fn summarize(v: &Value) -> String {
    let d = &v["data"];
    json!({
        "event_id": v["eventId"],
        "timestamp": v["timestamp"],
        "to": d["to"],
        "from": d["from"],
        "reply": d["reply"],
        "correlation_id": d["correlation_id"],
        "message": d["message"],
    })
    .to_string()
}

/// Take every pending knock in one inbox's spool, handing each line to
/// `emit` as soon as it is taken (so nothing already moved is lost if a
/// later file fails). A file another waiter took meanwhile is skipped.
/// Returns the number emitted.
fn drain(spool: &Path, peek: bool, mut emit: impl FnMut(String)) -> R<usize> {
    let mut items: Vec<(SystemTime, PathBuf)> = fs::read_dir(spool.join("new"))
        .ctx("read spool/new")?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .map(|p| {
            (
                fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .unwrap_or(UNIX_EPOCH),
                p,
            )
        })
        .collect();
    items.sort();
    let mut n = 0;
    for (_, p) in items {
        let raw = match fs::read(&p) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read spooled knock: {e}")),
        };
        if !peek {
            let dest = spool.join("done").join(p.file_name().unwrap());
            match fs::rename(&p, dest) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("move to spool/done: {e}")),
            }
        }
        let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        emit(format!("KNOCK {}", summarize(&v)));
        n += 1;
    }
    Ok(n)
}

fn cmd_wait(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    let list = inboxes_of(home, &cfg)?;
    let ib = find_inbox(&list, opts.get("label").map(String::as_str))?;
    ensure_dirs(&ib.spool)?;
    let timeout = match opts.get("timeout") {
        Some(t) => Some(t.parse::<u64>().ctx("--timeout")?),
        None => None,
    };
    let peek = opts.contains_key("peek");
    let start = Instant::now();
    // Only inboxes with an on_knock profile advertise a listener; --peek
    // never does.
    let mut hb = if peek || ib.on_knock.is_none() {
        None
    } else {
        Some(launch::Listener::new(ib))
    };
    loop {
        if let Some(h) = &hb {
            h.beat();
        }
        if drain(&ib.spool, peek, |l| println!("{l}"))? > 0 {
            // Keep the inbox "listened-to" while the agent works on the knock.
            if let (Some(h), Some(p)) = (hb.as_mut(), &ib.on_knock) {
                h.hold(p.listener_hold_secs.unwrap_or(launch::DEFAULT_HOLD_SECS));
            }
            return Ok(());
        }
        if let Some(t) = timeout {
            if start.elapsed().as_secs() >= t {
                println!("NO_KNOCK within {t}s");
                drop(hb);
                std::process::exit(3);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------- status / test

fn count(dir: &Path) -> usize {
    fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

fn cmd_status(home: &Path) -> R<()> {
    let cfg = load_config(home)?;
    println!("home:          {}", home.display());
    println!("server:        {}", cfg.server);
    println!("listen:        {}", cfg.listen);
    println!(
        "client_id:     {}",
        cfg.client_id.as_deref().unwrap_or("(not registered)")
    );
    match load_tokens(home) {
        Ok(t) => {
            let left = t.expires_at as i64 - now() as i64;
            println!(
                "access token:  {}",
                if left > 0 {
                    format!("valid {left}s")
                } else {
                    "expired".into()
                }
            );
            println!(
                "refresh token: {}",
                if t.refresh_token.is_some() {
                    "present"
                } else {
                    "none"
                }
            );
            println!(
                "scope:         {}",
                t.scope.as_deref().unwrap_or("(not reported)")
            );
        }
        Err(e) => println!("auth:          {e}"),
    }
    println!("inboxes:");
    let (list, bad) = inboxes_split(home, &cfg);
    for (l, e) in &bad {
        println!("  {l}\n    ERROR: {e}");
    }
    for ib in list {
        let sub = if ib.primary {
            cfg.subscription_id.clone()
        } else {
            cfg.inboxes
                .iter()
                .find(|x| x.label == ib.label)
                .and_then(|x| x.subscription_id.clone())
        };
        println!(
            "  {}{}\n    callback:     {}\n    subscription: {}\n    secret:       {}\n    spool:        {} new, {} done",
            ib.label,
            if ib.primary { " (default)" } else { "" },
            ib.callback_url,
            sub.as_deref().unwrap_or("(none yet)"),
            if ib.secret_path.exists() { "present" } else { "MISSING" },
            count(&ib.spool.join("new")),
            count(&ib.spool.join("done")),
        );
        if let Some(p) = &ib.poll {
            println!(
                "    delivery:     poll every {}s, idle backoff up to {}s",
                p.interval_secs, p.max_backoff_secs
            );
        }
        if let Some(p) = &ib.on_knock {
            println!(
                "    on_knock:     members {:?}, cli {}, mode {}, cwd {}",
                p.members,
                p.cli.as_deref().unwrap_or("claude"),
                p.mode.as_deref().unwrap_or("fresh"),
                p.cwd.as_deref().unwrap_or("(user profile)")
            );
            println!(
                "    listener:     {}",
                if launch::listener_live(&ib, now()) {
                    "live (wait is running)"
                } else {
                    "none"
                }
            );
            println!(
                "    last launch:  {}",
                launch::last_launch(&ib).unwrap_or_else(|| "(none)".into())
            );
        }
    }
    Ok(())
}

/// `knockd release --label L`: drop the listener hold so the next member
/// knock launches a session again.
fn cmd_release(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    let list = inboxes_of(home, &cfg)?;
    let ib = find_inbox(&list, opts.get("label").map(String::as_str))?;
    println!(
        "released {} listener slot(s) for {}",
        launch::release(ib),
        ib.label
    );
    Ok(())
}

/// `knockd launch --label L`: runs as the user (started by the trigger).
fn cmd_launch(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    let list = inboxes_of(home, &cfg)?;
    let ib = find_inbox(&list, opts.get("label").map(String::as_str))?;
    launch::run_request(ib)
}

/// Add an inbox to the config, or find the existing one: calling it again for
/// the same label changes nothing. Creates the secret and spool only when
/// missing. Returns the inbox and whether it was newly added.
fn add_inbox_local(home: &Path, label: &str, callback: Option<String>) -> R<(Inbox, bool)> {
    if !valid_label(label) {
        return Err(
            "invalid label: letters, digits, _ -, inner dots only; no reserved names".into(),
        );
    }
    update_config(home, |cfg| {
        let exact_extra = cfg.inboxes.iter().find(|x| x.label == label);
        let exists = cfg.label == label || exact_extra.is_some();
        if !exists
            && (cfg.label.eq_ignore_ascii_case(label)
                || cfg
                    .inboxes
                    .iter()
                    .any(|x| x.label.eq_ignore_ascii_case(label)))
        {
            return Err(format!(
                "inbox {label} already exists under a different case (labels are case-insensitive)"
            ));
        }
        if let (Some(x), Some(cb)) = (exact_extra, &callback) {
            if x.callback_url.as_deref() != Some(cb.as_str()) {
                return Err(format!(
                    "inbox {label} already exists with a different callback_url; edit config.json to change it"
                ));
            }
        }
        if !exists {
            cfg.inboxes.push(ExtraInbox {
                label: label.to_string(),
                callback_url: callback,
                ..Default::default()
            });
        }
        let (list, bad) = inboxes_split(home, cfg);
        if let Some((_, e)) = bad.into_iter().find(|(l, _)| l == label) {
            if !exists {
                cfg.inboxes.pop();
            }
            return Err(e);
        }
        let ib = list
            .into_iter()
            .find(|i| i.label == label)
            .ok_or("inbox not found")?;
        ensure_dirs(&ib.spool)?;
        if !ib.secret_path.exists() {
            let dir = ib.secret_path.parent().unwrap();
            mkdir_private(dir)?;
            restrict(dir, true);
            let secret = stoa_wire::encode_whsec_secret(&rand_bytes(32));
            write_atomic(&ib.secret_path, secret.as_bytes())?;
            restrict(&ib.secret_path, false);
        }
        Ok((ib, !exists))
    })
}

fn subscription_of(cfg: &Config, ib: &Inbox) -> Option<String> {
    if ib.primary {
        cfg.subscription_id.clone()
    } else {
        cfg.inboxes
            .iter()
            .find(|x| x.label == ib.label)
            .and_then(|x| x.subscription_id.clone())
    }
}

/// Outcome of a signed verification probe against a callback URL.
#[derive(Debug, PartialEq)]
enum Probe {
    /// 200 and the challenge came back: something holding the secret answered.
    Verified,
    /// A reply that is not a verified challenge echo (404 = prefix not routed
    /// or label unknown, 401 = wrong secret).
    Rejected(String),
    /// Nothing answered (connection refused, DNS, timeout).
    Unreachable(String),
}

/// POST a signed `verification` challenge, exactly as stoa does when it
/// subscribes, and check that it is echoed back. Used to learn whether the
/// local `serve` has loaded a label and (`doctor`) whether a public URL
/// reaches it.
fn probe_callback(url: &str, secret: &[u8]) -> Probe {
    let challenge = URL_SAFE_NO_PAD.encode(rand_bytes(12));
    let body = stoa_wire::challenge_body(&challenge);
    let id = format!("evt_probe_{}", URL_SAFE_NO_PAD.encode(rand_bytes(6)));
    let ts = now() as i64;
    let ag = match tls_agent(Duration::from_secs(8)) {
        Ok(a) => a,
        Err(e) => return Probe::Unreachable(e),
    };
    let r = ag
        .post(url)
        .set("Content-Type", "application/json")
        .set(stoa_wire::HEADER_ID, &id)
        .set(stoa_wire::HEADER_TIMESTAMP, &ts.to_string())
        .set(stoa_wire::HEADER_SIGNATURE, &sign(secret, &id, ts, &body))
        .send_bytes(&body);
    match r {
        Ok(resp) => match resp.into_json::<Value>() {
            Ok(v) if v["challenge"] == json!(challenge) => Probe::Verified,
            _ => Probe::Rejected("answered without echoing the challenge".into()),
        },
        Err(ureq::Error::Status(code, _)) => Probe::Rejected(format!("HTTP {code}")),
        Err(e) => Probe::Unreachable(e.to_string()),
    }
}

/// `knockd doctor [--label L]`: send each inbox's own signed verification
/// challenge to its configured callback URL, the way stoa does. Exits 0 only
/// when every URL answers with the echoed challenge, which proves the whole
/// path (tunnel prefix, `serve`, label, secret) rather than just a TCP port.
fn cmd_doctor(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    let list = inboxes_of(home, &cfg)?;
    let only = opts.get("label").map(String::as_str);
    if only.is_some() {
        find_inbox(&list, only)?;
    }
    let mut failed = 0;
    for ib in list.iter().filter(|i| only.is_none_or(|o| i.label == o)) {
        if ib.poll.is_some() {
            println!("skip  {}  polling mode: no callback to probe", ib.label);
            continue;
        }
        let probe = load_secret(&ib.secret_path)
            .map(|(_, secret)| probe_callback(&ib.callback_url, &secret))
            .unwrap_or_else(|e| Probe::Rejected(format!("cannot read secret: {e}")));
        match probe {
            Probe::Verified => println!("ok    {}  {}", ib.label, ib.callback_url),
            Probe::Rejected(why) => {
                failed += 1;
                println!("FAIL  {}  {}\n      {why}: an answer came back but not the signed challenge. Route the /knock/* prefix to knockd serve (a 404 usually means the prefix is not routed, a 401 that something else holds this path)", ib.label, ib.callback_url);
            }
            Probe::Unreachable(why) => {
                failed += 1;
                println!("FAIL  {}  {}\n      nothing answered ({why}): is `knockd serve` running and the tunnel up?", ib.label, ib.callback_url);
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} callback(s) not reachable"));
    }
    Ok(())
}

/// Claim and subscribe one inbox using the stored token (no browser). Does
/// nothing if the inbox already has a subscription. Subscribing needs the
/// local `serve` to answer the challenge, so this waits for `serve` to load
/// the new label (hot reload); with no `serve` running the label is claimed
/// and `serve` subscribes it on its next start.
fn register_inbox(home: &Path, ib: &Inbox) -> R<()> {
    let cfg = load_config(home)?;
    if let Some(id) = subscription_of(&cfg, ib) {
        println!(
            "inbox {} is already registered (subscription {id})",
            ib.label
        );
        return Ok(());
    }
    require_session(home, &cfg)
        .map_err(|e| format!("inbox {} added locally but not registered: {e}", ib.label))?;
    let backend = backend_of(ib);
    let r = call_tool(
        home,
        &cfg,
        "knock.register_subscriber",
        json!({"label": ib.label, "backend": backend}),
    )?;
    println!("label {} claimed with backend {backend}: {r}", ib.label);
    if ib.poll.is_some() {
        println!("{} is polled by `knockd serve`; no subscription", ib.label);
        return Ok(());
    }
    let (_, secret) = load_secret(&ib.secret_path)?;
    let local = format!("http://{}/knock/{}", cfg.listen, ib.label);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match probe_callback(&local, &secret) {
            Probe::Verified => break,
            Probe::Unreachable(_) => {
                println!(
                    "knockd serve is not running; start it and it subscribes {} on start",
                    ib.label
                );
                return Ok(());
            }
            Probe::Rejected(why) if Instant::now() > deadline => {
                return Err(format!(
                    "serve is running but does not serve {} ({why}); see knockd.log",
                    ib.label
                ))
            }
            Probe::Rejected(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    let res = subscribe(home, &cfg, ib)?;
    println!("subscribed {}: {res}", ib.label);
    Ok(())
}

/// `knockd inbox add LABEL [--callback URL] [--local]`: config, secret,
/// spool, claim and subscribe in one step; idempotent. A running `serve`
/// picks the label up by itself. `--local` skips claim and subscribe.
/// `knockd inbox list`.
fn cmd_inbox(home: &Path, args: &[String], opts: &HashMap<String, String>) -> R<()> {
    match args.first().map(String::as_str) {
        Some("add") => {
            let label = args
                .get(1)
                .filter(|a| !a.starts_with("--"))
                .ok_or("usage: knockd inbox add LABEL [--callback URL] [--local]")?;
            let (ib, created) = add_inbox_local(home, label, opts.get("callback").cloned())?;
            if created {
                println!(
                    "added inbox {label}\n  callback: {}\n  spool:    {}",
                    ib.callback_url,
                    ib.spool.display()
                );
            }
            if opts.contains_key("local") {
                return Ok(());
            }
            register_inbox(home, &ib)
        }
        Some("list") | None => {
            let cfg = load_config(home)?;
            let (list, bad) = inboxes_split(home, &cfg);
            for ib in list {
                println!("{}", ib.label);
            }
            for (l, e) in bad {
                println!("{l} (ERROR: {e})");
            }
            Ok(())
        }
        Some(o) => Err(format!("unknown inbox subcommand {o}")),
    }
}

/// The fake knock sent by `test-deliver`; `--from L` sets `from.label`
/// (needed to pass an inbox's on_knock `members` check).
fn test_event(to: &str, from_label: Option<&str>, event_id: &str, message: &str) -> Value {
    let mut from = json!({"kind": "knockd-test"});
    if let Some(l) = from_label {
        from["label"] = json!(l);
    }
    let envelope = stoa_wire::Envelope {
        to: to.to_string(),
        from,
        reply: None,
        correlation_id: event_id.to_string(),
        message: message.to_string(),
        hop_count: 0,
    };
    // the same body the server builds, so the fake knock cannot drift from it
    serde_json::from_slice(&stoa_wire::delivery_body(&envelope, &now().to_string())).unwrap()
}

fn cmd_test_deliver(home: &Path, opts: &HashMap<String, String>) -> R<()> {
    let cfg = load_config(home)?;
    let list = inboxes_of(home, &cfg)?;
    let ib = find_inbox(&list, opts.get("label").map(String::as_str))?;
    let (_, secret) = load_secret(&ib.secret_path)?;
    let path = url::Url::parse(&ib.callback_url)
        .ctx("callback_url")?
        .path()
        .to_string();
    let message = opts
        .get("message")
        .cloned()
        .unwrap_or_else(|| "knockd local test".into());
    let correlation = format!("test_{}", URL_SAFE_NO_PAD.encode(rand_bytes(9)));
    let event = test_event(
        &ib.label,
        opts.get("from").map(String::as_str),
        &correlation,
        &message,
    );
    let event_id = event["eventId"].as_str().unwrap_or_default().to_string();
    let body = serde_json::to_vec(&event).unwrap();
    let ts = now() as i64;
    let sig = sign(&secret, &event_id, ts, &body);
    let url = format!("http://{}{}", cfg.listen, path);
    let resp = read_resp(
        agent()?
            .post(&url)
            .set("Content-Type", "application/json")
            .set(stoa_wire::HEADER_ID, &event_id)
            .set(stoa_wire::HEADER_TIMESTAMP, &ts.to_string())
            .set(stoa_wire::HEADER_SIGNATURE, &sig)
            .send_bytes(&body),
    )?;
    println!("delivered {event_id}: HTTP {}", resp.status());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("evt_ab../\\cd"), "evt_abcd");
    }

    #[test]
    fn opts() {
        let o = parse_opts(&["--label".into(), "x".into(), "--peek".into()]);
        assert_eq!(o.get("label").map(String::as_str), Some("x"));
        assert_eq!(o.get("peek").map(String::as_str), Some("true"));
    }

    /// `inbox add` options for tests that must not talk to a server.
    fn local() -> HashMap<String, String> {
        HashMap::from([("local".to_string(), "true".to_string())])
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("knockd-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const OLD_CONFIG: &str = r#"{"server":"https://s.example","label":"main.claude","callback_url":"https://h.example/knock","listen":"127.0.0.1:8787","client_id":"abc","subscription_id":"sub1"}"#;

    fn setup(name: &str, extra: &[&str]) -> (PathBuf, Vec<Route>) {
        let home = tmp(name);
        fs::write(home.join("config.json"), OLD_CONFIG).unwrap();
        fs::write(
            home.join("secret.txt"),
            stoa_wire::encode_whsec_secret(&[1u8; 32]),
        )
        .unwrap();
        for l in extra {
            cmd_inbox(&home, &["add".into(), l.to_string()], &local()).unwrap();
        }
        let cfg = load_config(&home).unwrap();
        let routes = build_routes(&home, &cfg).unwrap();
        (home, routes)
    }

    fn deliver(home: &Path, routes: &[Route], path: &str, secret: &[u8], id: &str) -> u16 {
        let body = serde_json::to_vec(&json!({"eventId": id, "data": {"message": "hi"}})).unwrap();
        let ts = now() as i64;
        let sig = sign(secret, id, ts, &body);
        let hdr = |n: &str| match n {
            "webhook-id" => Some(id.to_string()),
            "webhook-timestamp" => Some(ts.to_string()),
            "webhook-signature" => Some(sig.clone()),
            _ => None,
        };
        handle(home, routes, true, path, &hdr, &body).0
    }

    fn secret_of(routes: &[Route], label: &str) -> Vec<u8> {
        routes
            .iter()
            .find(|r| r.inbox.label == label)
            .unwrap()
            .secret
            .clone()
    }

    #[test]
    fn old_config_loads_unchanged_as_one_inbox() {
        let cfg: Config = serde_json::from_str(OLD_CONFIG).unwrap();
        assert!(cfg.inboxes.is_empty());
        let home = Path::new("/h");
        let list = inboxes_of(home, &cfg).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].label, "main.claude");
        assert_eq!(list[0].spool, home.join("spool"));
        assert_eq!(list[0].secret_path, home.join("secret.txt"));
        // re-saving adds no `inboxes` key
        let v: Value = serde_json::from_slice(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        assert!(v.get("inboxes").is_none());
    }

    #[test]
    fn routing_legacy_path_and_per_label_path() {
        let (home, routes) = setup("routing", &["codex"]);
        let s1 = secret_of(&routes, "main.claude");
        let s2 = secret_of(&routes, "codex");
        assert_eq!(deliver(&home, &routes, "/knock", &s1, "e1"), 200);
        assert_eq!(
            deliver(&home, &routes, "/knock/main.claude", &s1, "e2"),
            200
        );
        assert_eq!(deliver(&home, &routes, "/knock/codex", &s2, "e3"), 200);
        assert_eq!(count(&home.join("spool/new")), 2);
        assert_eq!(count(&home.join("inboxes/codex/spool/new")), 1);
        // unknown label, and the legacy path never reaches an extra inbox
        assert_eq!(deliver(&home, &routes, "/knock/nope", &s1, "e4"), 404);
        assert_eq!(deliver(&home, &routes, "/other", &s1, "e5"), 404);
    }

    #[test]
    fn per_label_secret_is_enforced() {
        let (home, routes) = setup("secrets", &["codex"]);
        let s1 = secret_of(&routes, "main.claude");
        let s2 = secret_of(&routes, "codex");
        assert_ne!(s1, s2);
        assert_eq!(deliver(&home, &routes, "/knock/codex", &s1, "x1"), 401);
        assert_eq!(
            deliver(&home, &routes, "/knock/main.claude", &s2, "x2"),
            401
        );
        assert_eq!(deliver(&home, &routes, "/knock", &s2, "x3"), 401);
        assert_eq!(
            count(&home.join("spool/new")) + count(&home.join("inboxes/codex/spool/new")),
            0
        );
    }

    #[test]
    fn wait_drains_only_its_own_label() {
        let (home, routes) = setup("isolation", &["codex"]);
        let s1 = secret_of(&routes, "main.claude");
        let s2 = secret_of(&routes, "codex");
        deliver(&home, &routes, "/knock", &s1, "a1");
        deliver(&home, &routes, "/knock/codex", &s2, "c1");
        let cfg = load_config(&home).unwrap();
        let list = inboxes_of(&home, &cfg).unwrap();
        let mut out = Vec::new();
        assert_eq!(drain(&list[1].spool, false, |l| out.push(l)).unwrap(), 1);
        assert!(out[0].contains("c1"));
        assert_eq!(
            count(&list[0].spool.join("new")),
            1,
            "other label untouched"
        );
        let mut out = Vec::new();
        assert_eq!(drain(&list[0].spool, true, |l| out.push(l)).unwrap(), 1);
        assert!(out[0].contains("a1"));
        assert_eq!(count(&list[0].spool.join("new")), 1, "peek keeps it");
        assert!(find_inbox(&list, Some("missing")).is_err());
        assert_eq!(find_inbox(&list, None).unwrap().label, "main.claude");
    }

    #[test]
    fn inbox_add_validates_and_rejects_duplicates() {
        let (home, _) = setup("add", &["codex"]);
        // adding the same label again is a no-op, not an error
        let before = fs::read(home.join("config.json")).unwrap();
        assert!(cmd_inbox(&home, &["add".into(), "codex".into()], &local()).is_ok());
        assert_eq!(before, fs::read(home.join("config.json")).unwrap());
        // ... unless it asks for a different callback
        let other = HashMap::from([
            ("local".to_string(), "true".to_string()),
            (
                "callback".to_string(),
                "https://h.example/knock/codex?x=1".to_string(),
            ),
        ]);
        assert!(cmd_inbox(&home, &["add".into(), "codex".into()], &other).is_err());
        assert!(cmd_inbox(&home, &["add".into(), "../evil".into()], &local()).is_err());
        // the primary label is already an inbox: also a no-op
        assert!(cmd_inbox(&home, &["add".into(), "main.claude".into()], &local()).is_ok());
        let cfg = load_config(&home).unwrap();
        assert_eq!(cfg.inboxes.len(), 1);
        let list = inboxes_of(&home, &cfg).unwrap();
        assert_eq!(list[1].callback_url, "https://h.example/knock/codex");
    }

    #[test]
    fn labels_are_path_safe() {
        for bad in [
            ".", "..", ".x", "x.", "nul", "NUL.txt", "Com1", "lpt9.x", "a/b", "a\\b", "", "a b",
        ] {
            assert!(!valid_label(bad), "{bad:?} should be rejected");
        }
        for ok in ["codex", "main.claude", "a_b", "com10", "nulx"] {
            assert!(valid_label(ok), "{ok:?} should be accepted");
        }
        let (home, _) = setup("labels", &["codex"]);
        for bad in [".", "..", ".x", "nul"] {
            assert!(
                cmd_inbox(&home, &["add".into(), bad.into()], &local()).is_err(),
                "{bad}"
            );
        }
        // case-only duplicates, including against the primary
        assert!(cmd_inbox(&home, &["add".into(), "Codex".into()], &local()).is_err());
        assert!(cmd_inbox(&home, &["add".into(), "MAIN.CLAUDE".into()], &local()).is_err());
        assert!(!home.join("inboxes").join("..").join("x").exists());
        assert_eq!(load_config(&home).unwrap().inboxes.len(), 1);
    }

    #[test]
    fn broken_extra_inbox_does_not_break_primary() {
        let (home, _) = setup("broken", &["codex"]);
        // hand-edit: an invalid label, a case duplicate, a bad callback path, a missing secret
        let mut cfg = load_config(&home).unwrap();
        for l in ["..", "CODEX"] {
            cfg.inboxes.push(ExtraInbox {
                label: l.into(),
                ..Default::default()
            });
        }
        cfg.inboxes.push(ExtraInbox {
            label: "odd".into(),
            callback_url: Some("https://h.example/other".into()),
            ..Default::default()
        });
        cfg.inboxes.push(ExtraInbox {
            label: "nosecret".into(),
            ..Default::default()
        });
        save_config(&home, &cfg).unwrap();
        let (list, bad) = inboxes_split(&home, &cfg);
        assert_eq!(bad.len(), 3);
        assert_eq!(list.len(), 3); // primary, codex, nosecret (secret checked at serve time)
        let routes = build_routes(&home, &cfg).unwrap();
        let labels: Vec<&str> = routes.iter().map(|r| r.inbox.label.as_str()).collect();
        assert_eq!(labels, ["main.claude", "codex"]);
        let s1 = secret_of(&routes, "main.claude");
        assert_eq!(deliver(&home, &routes, "/knock", &s1, "p1"), 200);
        let mut out = Vec::new();
        assert_eq!(drain(&list[0].spool, false, |l| out.push(l)).unwrap(), 1);
        assert!(cmd_status(&home).is_ok());
    }

    #[test]
    fn drain_skips_vanished_files() {
        let (home, routes) = setup("vanish", &[]);
        let s1 = secret_of(&routes, "main.claude");
        deliver(&home, &routes, "/knock", &s1, "v1");
        deliver(&home, &routes, "/knock", &s1, "v2");
        let spool = home.join("spool");
        let mut n = 0;
        // another waiter takes the second file while we are emitting the first
        let d = drain(&spool, false, |_| {
            n += 1;
            for e in fs::read_dir(spool.join("new")).unwrap() {
                let _ = fs::remove_file(e.unwrap().path());
            }
        })
        .unwrap();
        assert_eq!((d, n), (1, 1));
    }

    #[test]
    fn concurrent_config_updates_do_not_lose_writes() {
        let (home, _) = setup("cfglock", &[]);
        let handles: Vec<_> = (0..6)
            .map(|i| {
                let h = home.clone();
                std::thread::spawn(move || {
                    cmd_inbox(&h, &["add".into(), format!("inbox{i}")], &local()).unwrap()
                })
            })
            .collect();
        for t in handles {
            t.join().unwrap();
        }
        assert_eq!(load_config(&home).unwrap().inboxes.len(), 6);
    }

    #[test]
    fn members_gate_returns_403_and_test_deliver_sets_from() {
        let (home, _) = setup("members", &[]);
        let mut cfg = load_config(&home).unwrap();
        cfg.on_knock = Some(OnKnock {
            members: vec!["planner".into()],
            ..Default::default()
        });
        save_config(&home, &cfg).unwrap();
        let routes = build_routes(&home, &cfg).unwrap();
        let secret = secret_of(&routes, "main.claude");
        let send = |from: Option<&str>, id: &str| {
            let body = serde_json::to_vec(&test_event("main.claude", from, id, "hi")).unwrap();
            let ts = now() as i64;
            let sig = sign(&secret, id, ts, &body);
            let (idc, tsc) = (id.to_string(), ts.to_string());
            let hdr = move |n: &str| match n {
                "webhook-id" => Some(idc.clone()),
                "webhook-timestamp" => Some(tsc.clone()),
                "webhook-signature" => Some(sig.clone()),
                _ => None,
            };
            handle(&home, &routes, true, "/knock", &hdr, &body).0
        };
        assert_eq!(send(Some("planner"), "m1"), 200);
        assert_eq!(send(Some("other.planner"), "m2"), 403); // exact match only
        assert_eq!(send(None, "m3"), 403);
        assert_eq!(count(&home.join("spool/new")), 1);
        // empty members rejects every knock
        let mut cfg2 = load_config(&home).unwrap();
        cfg2.on_knock = Some(OnKnock::default());
        let routes2 = build_routes(&home, &cfg2).unwrap();
        let body = serde_json::to_vec(&test_event("x", Some("planner"), "m4", "hi")).unwrap();
        let ts = now() as i64;
        let sig = sign(&secret, "m4", ts, &body);
        let hdr = |n: &str| match n {
            "webhook-id" => Some("m4".to_string()),
            "webhook-timestamp" => Some(ts.to_string()),
            "webhook-signature" => Some(sig.clone()),
            _ => None,
        };
        assert_eq!(handle(&home, &routes2, true, "/knock", &hdr, &body).0, 403);
        assert_eq!(
            test_event("x", Some("planner"), "e", "m")["data"]["from"]["label"],
            "planner"
        );
        assert!(test_event("x", None, "e", "m")["data"]["from"]
            .get("label")
            .is_none());
    }

    #[cfg(windows)]
    fn link_dir(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(unix)]
    fn link_dir(link: &Path, target: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    fn split_with(home: &Path, x: ExtraInbox) -> (usize, Vec<(String, String)>) {
        let mut cfg = load_config(home).unwrap();
        cfg.inboxes = vec![x];
        let (list, bad) = inboxes_split(home, &cfg);
        (list.len(), bad)
    }

    #[test]
    fn inbox_paths_are_confined_to_home() {
        let (home, _) = setup("confine", &[]);
        let ex = |spool: Option<&str>, secret: Option<&str>| ExtraInbox {
            label: "x".into(),
            spool_dir: spool.map(String::from),
            secret_file: secret.map(String::from),
            ..Default::default()
        };
        let outside = tmp("confine-outside");
        // absolute path outside home
        let (n, bad) = split_with(&home, ex(Some(outside.to_str().unwrap()), None));
        assert_eq!((n, bad.len()), (1, 1));
        let (_, bad) = split_with(
            &home,
            ex(None, Some(outside.join("s.txt").to_str().unwrap())),
        );
        assert_eq!(bad.len(), 1);
        // `..` escaping home, including via a nested path
        assert_eq!(split_with(&home, ex(Some("../escape"), None)).1.len(), 1);
        assert_eq!(split_with(&home, ex(Some("."), None)).1.len(), 1); // parent would be outside home
        assert_eq!(
            split_with(&home, ex(Some("a/../../escape"), None)).1.len(),
            1
        );
        // `..` that stays inside is fine, and so is a plain relative override
        assert!(split_with(&home, ex(Some("a/../custom/spool"), None))
            .1
            .is_empty());
        let (n, bad) = split_with(&home, ex(Some("custom/spool"), Some("custom/secret.txt")));
        assert_eq!((n, bad.len()), (2, 0));
        // sibling dir sharing a string prefix with home is not "inside"
        let sibling = PathBuf::from(format!("{}-evil", home.display()));
        fs::create_dir_all(&sibling).unwrap();
        assert!(confine(&home, &sibling).is_err());
        // a junction/symlink under home pointing outside
        let link = home.join("planted");
        if link_dir(&link, &outside) {
            assert!(confine(&home, &link.join("spool")).is_err());
            let (_, bad) = split_with(&home, ex(Some("planted/spool"), None));
            assert_eq!(bad.len(), 1, "{bad:?}");
            // a broken extra is skipped, the primary still serves
            let mut cfg = load_config(&home).unwrap();
            cfg.inboxes = vec![ex(Some("planted/spool"), None)];
            let routes = build_routes(&home, &cfg).unwrap();
            assert_eq!(routes.len(), 1);
            assert!(
                !outside.join("spool").exists(),
                "nothing was created outside home"
            );
        } else {
            eprintln!("skipped: could not create a junction/symlink here");
        }
    }

    #[test]
    fn poll_settings_default_and_reject_nonsense() {
        let p: Poll = serde_json::from_str("{}").unwrap();
        assert_eq!((p.interval_secs, p.max_backoff_secs), (30, 300));
        assert!(p.validate().is_ok());
        let zero: Poll = serde_json::from_str(r#"{"interval_secs":0}"#).unwrap();
        assert!(zero.validate().is_err());
        let inverted: Poll =
            serde_json::from_str(r#"{"interval_secs":60,"max_backoff_secs":30}"#).unwrap();
        assert!(inverted.validate().is_err());
    }

    #[test]
    fn backoff_doubles_while_idle_resets_on_knock_and_is_capped() {
        let p = Poll {
            interval_secs: 10,
            max_backoff_secs: 50,
        };
        let mut w = 0;
        let mut seen = Vec::new();
        for _ in 0..5 {
            w = next_wait(w, &p, false);
            seen.push(w);
        }
        assert_eq!(seen, vec![20, 40, 50, 50, 50]);
        assert_eq!(
            next_wait(40, &p, true),
            10,
            "a knock resets to the interval"
        );
        assert_eq!(next_wait(0, &p, false), 20);
    }

    #[test]
    fn polled_inbox_is_claimed_with_the_inbox_backend() {
        let (home, routes) = setup("poll-backend", &[]);
        let mut cfg = load_config(&home).unwrap();
        cfg.poll = Some(Poll {
            interval_secs: 5,
            max_backoff_secs: 60,
        });
        let (list, _) = inboxes_split(&home, &cfg);
        assert_eq!(backend_of(&list[0]), "inbox");
        cfg.poll = None;
        let (list, _) = inboxes_split(&home, &cfg);
        assert_eq!(backend_of(&list[0]), "mcp-events");
        assert_eq!(routes.len(), 1);
    }
}
