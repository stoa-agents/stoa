//! On-knock launch hook.
//!
//! Trust model: guard the edge, trust the mesh. The webhook HMAC and the
//! profile's `members` list (checked against the envelope's `from.label`) are
//! the strict checks. A knock that passes both is trusted and may choose cwd,
//! CLI, mode, session and permission mode; the profile only supplies defaults.
//!
//! knockd runs entirely in user context (`serve` is a per-user task), so there
//! is no local privilege boundary and none is needed.
//!
//! Flow: `serve` notices pending knocks with no live `wait` listener, moves
//! them to `done/`, writes `launch-request.json` and spawns
//! `knockd launch --label L` (or runs an opt-in configured `trigger`), which
//! runs the request's argv in its cwd and audits to `launches.jsonl`.

use super::*;
use std::sync::Mutex;

const LISTENER_TTL_SECS: u64 = 10;
const RUNNER_TTL_SECS: u64 = 60; // generous: laptops sleep/hibernate
const START_GRACE_SECS: u64 = 90;
const DEFAULT_TRIGGER_TIMEOUT_SECS: u64 = 30;
const DEFAULT_GRACE_SECS: u64 = 5;
const MAX_ATTEMPTS: u32 = 3;
pub const DEFAULT_HOLD_SECS: u64 = 600;
const AUDIT_MAX_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_PERMISSION_MODE: &str = "acceptEdits";
const CLIS: [&str; 2] = ["claude", "codex"];
const MODES: [&str; 3] = ["fresh", "resume", "continue"];

/// When this `serve` process started. A run marker last written before this
/// belongs to a previous boot/run (its pid may now be an unrelated process),
/// so it is never trusted as alive.
static SERVE_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn set_serve_start(t: u64) {
    SERVE_START.store(t, std::sync::atomic::Ordering::SeqCst);
}

static LAUNCH_LOCK: Mutex<()> = Mutex::new(());

/// Per-inbox launch profile (`on_knock` in config). All fields optional
/// except that an empty `members` list launches nothing.
#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct OnKnock {
    /// `from.label` values allowed to cause a launch (others get HTTP 403).
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `claude` (default) or `codex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<String>,
    /// `fresh` (default), `resume` or `continue`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    /// Opt-in: argv that starts the runner instead of spawning
    /// `knockd launch` directly (`{label}` is replaced), e.g. to hand off to
    /// a scheduled task. Default: spawn directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<Vec<String>>,
    /// How long a configured `trigger` may run before it is killed and the
    /// knocks go back to the spool for a retry (default 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_timeout_secs: Option<u64>,
    /// Command templates keyed `<cli>.<mode>`; each is an argv vector with
    /// `{prompt} {session} {permission_mode} {cwd}` placeholders.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub templates: HashMap<String, Vec<String>>,
    /// A knock must be this old before it launches, giving a `wait` that is
    /// being restarted time to take it first (default 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_secs: Option<u64>,
    /// After `wait` returns a knock the inbox still counts as listened-to
    /// for this long (default 600), so knocks arriving while the agent works
    /// do not start a second session. `knockd release` gives the slot up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_hold_secs: Option<u64>,
}

#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct Spec {
    pub cwd: String,
    pub cli: String,
    pub mode: String,
    pub session: Option<String>,
    pub permission_mode: String,
}

#[derive(Clone, Debug)]
struct Knock {
    file: String,
    event_id: String,
    from: String,
    reply: String,
    correlation: String,
    timestamp: String,
    prompt: String,
    context: Vec<String>,
    launch: Value,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    NoProfile,
    ListenerLive,
    InFlight,
    Idle,
    Backoff,
    Launched(usize),
}

pub fn inbox_dir(ib: &Inbox) -> PathBuf {
    ib.spool
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

// ------------------------------------------------------------ membership

pub fn from_label(v: &Value) -> Option<String> {
    v["data"]["from"]["label"].as_str().map(String::from)
}

pub fn is_member(p: &OnKnock, v: &Value) -> bool {
    from_label(v)
        .map(|l| p.members.iter().any(|m| m == &l))
        .unwrap_or(false)
}

// ------------------------------------------------------------ listener

fn listeners_dir(ib: &Inbox) -> PathBuf {
    inbox_dir(ib).join("listeners")
}

/// One heartbeat file per waiting process (`listeners/<id>.json`, holding an
/// expiry). A crashed waiter's file simply expires; one waiter exiting never
/// removes another's. After a knock the waiter calls `hold`, which keeps its
/// file alive for the hold period instead of deleting it on drop.
pub struct Listener {
    path: PathBuf,
    keep: bool,
}

impl Listener {
    pub fn new(ib: &Inbox) -> Listener {
        Listener::with_id(ib, &std::process::id().to_string())
    }
    pub fn with_id(ib: &Inbox, id: &str) -> Listener {
        let d = listeners_dir(ib);
        let _ = ensure_dir_safe(&d);
        Listener {
            path: d.join(format!("{}.json", safe_name(id))),
            keep: false,
        }
    }
    fn write(&self, until: u64) {
        let _ = write_atomic(
            &self.path,
            json!({"pid": std::process::id(), "until": until})
                .to_string()
                .as_bytes(),
        );
    }
    pub fn beat(&self) {
        self.write(now() + LISTENER_TTL_SECS);
    }
    pub fn hold(&mut self, secs: u64) {
        self.write(now() + secs);
        self.keep = true;
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// `<digits>.json`, nothing else.
fn is_listener_name(n: &str) -> bool {
    n.strip_suffix(".json")
        .map(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(false)
}

/// Listener files, never following links: the directory must be a plain
/// directory and each entry a plain file named `<digits>.json`.
fn listener_files(ib: &Inbox) -> Vec<PathBuf> {
    let d = listeners_dir(ib);
    match fs::symlink_metadata(&d) {
        Ok(md) if md.is_dir() && !is_reparse(&md) => {}
        _ => return Vec::new(),
    }
    fs::read_dir(&d)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(is_listener_name)
                .unwrap_or(false)
        })
        .filter(|e| {
            fs::symlink_metadata(e.path())
                .map(|m| m.is_file() && !is_reparse(&m))
                .unwrap_or(false)
        })
        .map(|e| e.path())
        .collect()
}

pub fn listener_live(ib: &Inbox, at: u64) -> bool {
    let mut live = false;
    for f in listener_files(ib) {
        let until = fs::read(&f)
            .ok()
            .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
            .and_then(|v| v["until"].as_u64())
            .unwrap_or(0);
        if until >= at {
            live = true;
        } else {
            let _ = fs::remove_file(&f);
        }
    }
    live
}

/// `knockd release`: give up the hold (and any listener slot) explicitly.
pub fn release(ib: &Inbox) -> usize {
    listener_files(ib)
        .iter()
        .filter(|f| fs::remove_file(f).is_ok())
        .count()
}

fn fresh(path: &Path, ttl: u64, at: u64) -> bool {
    fs::read(path)
        .ok()
        .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
        .and_then(|v| v["ts"].as_u64())
        .map(|ts| at.saturating_sub(ts) <= ttl)
        .unwrap_or(false)
}

// ------------------------------------------------------------ parsing

/// `message` may carry `{"launch": {...}}` as the whole message or in a
/// ```json fence. Returns (launch object, remaining prose).
fn extract_launch(msg: &str) -> (Value, String) {
    let t = msg.trim();
    if t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(t) {
            if v["launch"].is_object() {
                return (v["launch"].clone(), String::new());
            }
        }
    }
    if let Some(start) = msg.find("```json") {
        let after = &msg[start + 7..];
        if let Some(end) = after.find("```") {
            if let Ok(v) = serde_json::from_str::<Value>(after[..end].trim()) {
                if v["launch"].is_object() {
                    let rest = format!("{}{}", &msg[..start], &after[end + 3..]);
                    return (v["launch"].clone(), rest.trim().to_string());
                }
            }
        }
    }
    (Value::Null, msg.trim().to_string())
}

fn parse_knock(file: &str, v: &Value) -> Knock {
    let d = &v["data"];
    let msg = match &d["message"] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        o => o.to_string(),
    };
    let (launch, rest) = extract_launch(&msg);
    let prompt = launch["prompt"]
        .as_str()
        .map(String::from)
        .or(if rest.is_empty() { None } else { Some(rest) })
        .unwrap_or_else(|| msg.trim().to_string());
    let context = launch["context"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let from = from_label(v).unwrap_or_default();
    let reply = d["reply"]["label"]
        .as_str()
        .or(d["reply"].as_str())
        .map(String::from)
        .unwrap_or_else(|| from.clone());
    Knock {
        file: file.to_string(),
        event_id: v["eventId"].as_str().unwrap_or("").to_string(),
        from,
        reply,
        correlation: d["correlation_id"].as_str().unwrap_or("").to_string(),
        timestamp: v["timestamp"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| v["timestamp"].to_string()),
        prompt,
        context,
        launch,
    }
}

fn pick(launch: &Value, key: &str, allowed: Option<&[&str]>) -> Option<String> {
    let s = launch[key].as_str()?;
    if let Some(a) = allowed {
        if !a.contains(&s) {
            return None;
        }
    }
    Some(s.to_string())
}

fn resolve(p: &OnKnock, k: &Knock) -> Spec {
    let cli = pick(&k.launch, "cli", Some(&CLIS))
        .or(p.cli.clone().filter(|c| CLIS.contains(&c.as_str())))
        .unwrap_or_else(|| "claude".into());
    let mut mode = pick(&k.launch, "mode", Some(&MODES))
        .or(p.mode.clone().filter(|m| MODES.contains(&m.as_str())))
        .unwrap_or_else(|| "fresh".into());
    let session = pick(&k.launch, "session", None).or(p.session.clone());
    if mode == "resume" && session.is_none() {
        mode = "continue".into();
    }
    Spec {
        cwd: pick(&k.launch, "cwd", None)
            .or(p.cwd.clone())
            .unwrap_or_else(|| {
                std::env::var("USERPROFILE")
                    .or_else(|_| std::env::var("HOME"))
                    .unwrap_or_else(|_| ".".into())
            }),
        cli,
        mode,
        session,
        permission_mode: pick(&k.launch, "permission_mode", None)
            .or(p.permission_mode.clone())
            .unwrap_or_else(|| DEFAULT_PERMISSION_MODE.into()),
    }
}

// ------------------------------------------------------------ templates

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Flags checked against `claude --help` and `codex exec --help`.
pub fn default_template(key: &str) -> Option<Vec<String>> {
    Some(match key {
        "claude.fresh" => v(&[
            "claude",
            "-p",
            "{prompt}",
            "--permission-mode",
            "{permission_mode}",
        ]),
        "claude.resume" => v(&[
            "claude",
            "--resume",
            "{session}",
            "-p",
            "{prompt}",
            "--permission-mode",
            "{permission_mode}",
        ]),
        "claude.continue" => v(&[
            "claude",
            "--continue",
            "-p",
            "{prompt}",
            "--permission-mode",
            "{permission_mode}",
        ]),
        "codex.fresh" => v(&["codex", "exec", "{prompt}"]),
        "codex.resume" => v(&["codex", "exec", "resume", "{session}", "{prompt}"]),
        "codex.continue" => v(&["codex", "exec", "resume", "--last", "{prompt}"]),
        _ => return None,
    })
}

/// Substitute `{name}` tokens in one template element. Single pass, so
/// substituted text is never re-scanned. The result is one argv element.
fn subst(elem: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = elem;
    'outer: while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        for (name, val) in vars {
            let tok = format!("{{{name}}}");
            if rest[i..].starts_with(&tok) {
                out.push_str(val);
                rest = &rest[i + tok.len()..];
                continue 'outer;
            }
        }
        out.push('{');
        rest = &rest[i + 1..];
    }
    out.push_str(rest);
    out
}

pub fn build_argv(p: &OnKnock, spec: &Spec, prompt: &str) -> R<Vec<String>> {
    let key = format!("{}.{}", spec.cli, spec.mode);
    let tpl = p
        .templates
        .get(&key)
        .cloned()
        .or_else(|| default_template(&key))
        .ok_or_else(|| format!("no command template for {key}"))?;
    let session = spec.session.clone().unwrap_or_default();
    let vars = [
        ("session", session.as_str()),
        ("permission_mode", spec.permission_mode.as_str()),
        ("cwd", spec.cwd.as_str()),
        ("prompt", prompt),
    ];
    Ok(tpl.iter().map(|e| subst(e, &vars)).collect())
}

fn frame(label: &str, k: &Knock) -> String {
    let mut s = format!(
        "Knock from {} via knockd inbox {label} (correlation {}, event {}, {}). {} asks: {}.",
        k.from, k.correlation, k.event_id, k.timestamp, k.from, k.prompt
    );
    if !k.context.is_empty() {
        s.push_str(&format!(" Context: {}.", k.context.join(", ")));
    }
    s.push_str(&format!(
        " Reply by knock_send to {} with correlation_id {}.",
        k.reply, k.correlation
    ));
    s
}

// ------------------------------------------------------------ audit

/// Keep one old file: launches.jsonl -> launches.jsonl.1 when over `max`.
fn rotate_if_big(path: &Path, max: u64) {
    if fs::metadata(path).map(|m| m.len() > max).unwrap_or(false) {
        let old = path.with_extension("jsonl.1");
        let _ = fs::remove_file(&old);
        let _ = fs::rename(path, old);
    }
}

fn audit(dir: &Path, line: Value) {
    use std::io::Write;
    // serve and the runner both append; one lock keeps rotate+append atomic.
    let _lock = Lock::acquire(dir, "launches.lock").ok();
    rotate_if_big(&dir.join("launches.jsonl"), AUDIT_MAX_BYTES);
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("launches.jsonl"))
    {
        let _ = writeln!(f, "{line}");
    }
}

pub fn last_launch(ib: &Inbox) -> Option<String> {
    let raw = fs::read_to_string(inbox_dir(ib).join("launches.jsonl")).ok()?;
    let lines: Vec<Value> = raw
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let last = lines.iter().rev().find(|l| l["event"] == "launch")?;
    let exit = lines
        .iter()
        .rev()
        .find(|l| l["event"] == "exit" && l["id"] == last["id"])
        .map(|l| l["exit_code"].to_string());
    Some(format!(
        "at {} sender {} cli {} exit {}",
        last["time"],
        last["sender"],
        last["spec"]["cli"],
        exit.unwrap_or_else(|| "(running/unknown)".into())
    ))
}

// ------------------------------------------------------------ in-flight

fn req_path(ib: &Inbox) -> PathBuf {
    inbox_dir(ib).join("launch-request.json")
}
fn run_path(ib: &Inbox) -> PathBuf {
    inbox_dir(ib).join("launch-running.json")
}

/// Is a process with this pid still running? (Best effort; no new deps.)
pub fn pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")),
            Err(_) => true, // cannot tell: assume alive rather than replay
        }
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(true)
    }
}

fn retry_path(ib: &Inbox) -> PathBuf {
    inbox_dir(ib).join("launch-retry.json")
}

fn move_files(ib: &Inbox, files: &[String], from: &str, to: &str) {
    if ensure_dir_safe(&ib.spool.join(to)).is_err() {
        return;
    }
    for f in files {
        let _ = fs::rename(ib.spool.join(from).join(f), ib.spool.join(to).join(f));
    }
}

fn req_files(req: &Value) -> Vec<String> {
    req["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str().map(String::from))
        .collect()
}

/// A launch failed before the CLI started (runner never ran, spawn failed).
/// Knocks go back to `new/` with a retry count and backoff (90 s, 3 m, ...);
/// after MAX_ATTEMPTS they move to `failed/`. Returns the attempt number.
pub fn note_failure(ib: &Inbox, at: u64, files: &[String], event: &str, reason: &str) -> u32 {
    let prev = fs::read(retry_path(ib))
        .ok()
        .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
        .and_then(|v| v["count"].as_u64())
        .unwrap_or(0) as u32;
    let count = prev + 1;
    let abandoned = count >= MAX_ATTEMPTS;
    if abandoned {
        move_files(ib, files, "done", "failed");
        let _ = fs::remove_file(retry_path(ib));
    } else {
        move_files(ib, files, "done", "new");
        let next_at = at + 90 * (1u64 << (count - 1));
        let _ = write_atomic(
            &retry_path(ib),
            json!({"count": count, "next_at": next_at})
                .to_string()
                .as_bytes(),
        );
    }
    audit(
        &inbox_dir(ib),
        json!({"event": event, "time": at, "attempt": count, "reason": reason,
        "files": files, "abandoned": abandoned}),
    );
    count
}

fn in_backoff(ib: &Inbox, at: u64) -> bool {
    fs::read(retry_path(ib))
        .ok()
        .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
        .and_then(|v| v["next_at"].as_u64())
        .map(|n| n > at)
        .unwrap_or(false)
}

/// True while a launched process is (or is about to be) running.
/// - Runner never started within the grace: knocks are retried with backoff.
/// - Runner started but its heartbeat died: the CLI may have run, so the
///   knocks are not replayed (at most once after start); they go to `failed/`.
fn in_flight(home: &Path, ib: &Inbox, at: u64) -> bool {
    in_flight_since(
        home,
        ib,
        at,
        SERVE_START.load(std::sync::atomic::Ordering::SeqCst),
    )
}

fn in_flight_since(home: &Path, ib: &Inbox, at: u64, serve_start: u64) -> bool {
    if fresh(&run_path(ib), RUNNER_TTL_SECS, at) {
        return true;
    }
    let Ok(raw) = fs::read(req_path(ib)) else {
        return false;
    };
    let req: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let created = req["created"].as_u64().unwrap_or(0);
    let marker: Option<Value> = fs::read(run_path(ib))
        .ok()
        .map(|r| serde_json::from_slice(&r).unwrap_or(Value::Null));
    if marker.is_none() && at.saturating_sub(created) <= START_GRACE_SECS {
        return true;
    }
    if let Some(m) = &marker {
        // Stale heartbeat but the runner or CLI is still alive (laptop slept,
        // clock jumped): still in flight, never declare it lost. A marker
        // older than this serve's start is from a previous run/boot and its
        // pids may belong to unrelated processes, so it is not trusted.
        let current = m["ts"].as_u64().unwrap_or(0) >= serve_start;
        let alive = ["pid", "runner_pid"]
            .iter()
            .any(|k| m[*k].as_u64().map(|p| pid_alive(p as u32)).unwrap_or(false));
        if current && alive {
            return true;
        }
    }
    // "starting" = the runner died before spawning the CLI: safe to retry.
    let started = marker
        .as_ref()
        .map(|m| m["phase"] != "starting")
        .unwrap_or(false);
    let files = req_files(&req);
    let _ = fs::remove_file(req_path(ib));
    let _ = fs::remove_file(run_path(ib));
    if started {
        move_files(ib, &files, "done", "failed");
        audit(
            &inbox_dir(ib),
            json!({"event": "runner_lost", "time": at, "files": files}),
        );
        log(
            home,
            &format!(
                "launch runner for {} died after starting; knocks moved to failed/",
                ib.label
            ),
        );
    } else {
        let n = note_failure(ib, at, &files, "not_started", "runner did not start");
        log(
            home,
            &format!(
                "launch for {} did not start (attempt {n}); knocks returned to spool",
                ib.label
            ),
        );
    }
    false
}

// ------------------------------------------------------------ serve side

fn pending(ib: &Inbox, p: &OnKnock, at: u64) -> Vec<(Knock, Value)> {
    let grace = p.grace_secs.unwrap_or(DEFAULT_GRACE_SECS);
    let mut items: Vec<(SystemTime, PathBuf)> = fs::read_dir(ib.spool.join("new"))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .into_iter()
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
    let mut out = Vec::new();
    for (mt, path) in items {
        let age = mt
            .duration_since(UNIX_EPOCH)
            .map(|d| at.saturating_sub(d.as_secs()))
            .unwrap_or(u64::MAX);
        if age < grace {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if !is_member(p, &val) {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        out.push((parse_knock(&name, &val), val));
    }
    out
}

/// One decision step for an inbox with a profile. `trigger` starts the
/// user-context runner (injected so tests can fake it).
pub fn try_launch(
    home: &Path,
    ib: &Inbox,
    trigger: &dyn Fn(&Inbox, &OnKnock) -> R<()>,
    at: u64,
) -> R<Outcome> {
    let Some(p) = &ib.on_knock else {
        return Ok(Outcome::NoProfile);
    };
    let _g = LAUNCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if listener_live(ib, at) {
        return Ok(Outcome::ListenerLive);
    }
    if in_flight(home, ib, at) {
        return Ok(Outcome::InFlight);
    }
    if in_backoff(ib, at) {
        return Ok(Outcome::Backoff);
    }
    let all = pending(ib, p, at);
    let Some(first) = all.first() else {
        return Ok(Outcome::Idle);
    };
    let spec = resolve(p, &first.0);
    let group: Vec<&(Knock, Value)> = all.iter().filter(|(k, _)| resolve(p, k) == spec).collect();
    let names: Vec<String> = group.iter().map(|(k, _)| k.file.clone()).collect();
    let moved = handoff(ib, &names)?;
    let group: Vec<&(Knock, Value)> = group
        .into_iter()
        .filter(|(k, _)| moved.contains(&k.file))
        .collect();
    if group.is_empty() {
        return Ok(Outcome::Idle); // every file was taken by a waiter meanwhile
    }
    let prompt = group
        .iter()
        .map(|(k, _)| frame(&ib.label, k))
        .collect::<Vec<_>>()
        .join("\n\n");
    let event_ids: Vec<&str> = group.iter().map(|(k, _)| k.event_id.as_str()).collect();
    let senders: Vec<&str> = group.iter().map(|(k, _)| k.from.as_str()).collect();
    let dir = inbox_dir(ib);

    let argv = match build_argv(p, &spec, &prompt) {
        Ok(a) => a,
        Err(e) => {
            // Unlaunchable: retire the knocks so this does not retry forever.
            move_files(ib, &moved, "done", "failed");
            audit(
                &dir,
                json!({"event": "error", "time": at, "event_ids": event_ids, "sender": senders, "error": e}),
            );
            return Err(e);
        }
    };
    let id = format!("{at}-{}", URL_SAFE_NO_PAD.encode(rand_bytes(4)));
    let req = json!({"id": id, "label": ib.label, "created": at, "files": moved,
        "event_ids": event_ids, "sender": senders, "spec": spec, "argv": argv});
    if let Err(e) = write_atomic(&req_path(ib), req.to_string().as_bytes()) {
        move_files(ib, &moved, "done", "new");
        return Err(e);
    }
    if let Err(e) = trigger(ib, p) {
        move_files(ib, &moved, "done", "new");
        let _ = fs::remove_file(req_path(ib));
        return Err(format!("launch trigger failed: {e}"));
    }
    log(
        home,
        &format!(
            "launch requested for {} ({} knock(s))",
            ib.label,
            moved.len()
        ),
    );
    Ok(Outcome::Launched(moved.len()))
}

/// Move knocks new/ -> done/. A file a waiter already took is dropped from
/// the batch; any other failure puts back everything already moved.
fn handoff(ib: &Inbox, names: &[String]) -> R<Vec<String>> {
    let mut moved: Vec<String> = Vec::new();
    for f in names {
        match fs::rename(ib.spool.join("new").join(f), ib.spool.join("done").join(f)) {
            Ok(()) => moved.push(f.clone()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                move_files(ib, &moved, "done", "new");
                return Err(format!("hand knock to launch: {e}"));
            }
        }
    }
    Ok(moved)
}

/// What to run to start the runner: the opt-in configured `trigger` (argv,
/// `{label}` replaced), or `None` = spawn `knockd launch` directly. Config is
/// the user's own and `serve` runs as the user, so this crosses no boundary.
pub fn trigger_plan(p: &OnKnock, label: &str) -> Option<Vec<String>> {
    match &p.trigger {
        Some(t) if !t.is_empty() => Some(t.iter().map(|e| e.replace("{label}", label)).collect()),
        _ => None,
    }
}

pub fn real_trigger(home: &Path, ib: &Inbox, p: &OnKnock) -> R<()> {
    let Some(argv) = trigger_plan(p, &ib.label) else {
        let exe = std::env::current_exe().ctx("current_exe")?;
        let mut c = std::process::Command::new(exe);
        c.args(["launch", "--label", &ib.label, "--home"]).arg(home);
        // CREATE_BREAKAWAY_FROM_JOB so restarting serve's task does not kill a
        // running session; if the job forbids breakaway, retry without it.
        // 0x0800_0008 = CREATE_NO_WINDOW | DETACHED_PROCESS.
        #[cfg(windows)]
        let mut child = {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0008 | 0x0100_0000);
            match c.spawn() {
                Ok(ch) => ch,
                Err(_) => {
                    c.creation_flags(0x0800_0008);
                    c.spawn().ctx("spawn knockd launch")?
                }
            }
        };
        #[cfg(not(windows))]
        let mut child = c.spawn().ctx("spawn knockd launch")?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        return Ok(());
    };
    run_trigger(
        &argv,
        Duration::from_secs(
            p.trigger_timeout_secs
                .unwrap_or(DEFAULT_TRIGGER_TIMEOUT_SECS),
        ),
    )
}

/// Run a configured trigger to completion, killing it after `timeout` so a
/// hung trigger cannot block `serve`'s launch loop.
pub fn run_trigger(argv: &[String], timeout: Duration) -> R<()> {
    let mut child = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ctx(&format!("run {}", argv[0]))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(st)) => return Err(format!("{} exited {st}", argv[0])),
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} timed out after {}s and was killed",
                    argv[0],
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("wait for {}: {e}", argv[0])),
        }
    }
}

// ------------------------------------------------------------ runner side

/// `knockd launch --label L`: run the pending request as the current user.
pub fn run_request(ib: &Inbox) -> R<()> {
    let raw = fs::read(req_path(ib)).map_err(|_| "no launch request pending".to_string())?;
    let req: Value = serde_json::from_slice(&raw).ctx("parse launch request")?;
    let argv: Vec<String> = req["argv"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if argv.is_empty() {
        return Err("launch request has no argv".into());
    }
    let dir = inbox_dir(ib);
    let id = req["id"].clone();
    let cwd = req["spec"]["cwd"].as_str().unwrap_or(".").to_string();
    let runner_pid = std::process::id();
    // phase "starting" until the CLI exists, then "started": a runner that
    // dies in between is retried, one that dies later is not (at most once).
    let beat = |pid: u32, phase: &str| {
        let _ = write_atomic(
            &run_path(ib),
            json!({"pid": pid, "runner_pid": runner_pid, "ts": now(), "id": id, "phase": phase})
                .to_string()
                .as_bytes(),
        );
    };
    // Anything that fails before the CLI starts is retried (at-least-once).
    let pre_spawn_fail = |event: &str, msg: String| -> String {
        let _ = fs::remove_file(run_path(ib));
        let _ = fs::remove_file(req_path(ib));
        note_failure(ib, now(), &req_files(&req), event, &msg);
        msg
    };
    beat(runner_pid, "starting");
    let outlog = match fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("launch-output.log"))
    {
        Ok(f) => f,
        Err(e) => {
            return Err(pre_spawn_fail(
                "spawn_failed",
                format!("open launch-output.log: {e}"),
            ))
        }
    };
    let errlog = match outlog.try_clone() {
        Ok(f) => f,
        Err(e) => return Err(pre_spawn_fail("spawn_failed", format!("log handle: {e}"))),
    };
    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(&cwd)
        .stdin(std::process::Stdio::null())
        .stdout(outlog)
        .stderr(errlog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // The CLI never started: at-least-once, so knocks go back to the
            // spool with a retry count/backoff (failed/ after MAX_ATTEMPTS).
            return Err(pre_spawn_fail(
                "spawn_failed",
                format!("spawn {}: {e}", argv[0]),
            ));
        }
    };
    let _ = fs::remove_file(retry_path(ib));
    let cid = child.id();
    beat(cid, "started");
    audit(
        &dir,
        json!({"event": "launch", "id": id, "time": now(), "label": ib.label,
        "event_ids": req["event_ids"], "sender": req["sender"], "spec": req["spec"],
        "argv": argv, "pid": cid, "exit_code": null}),
    );
    let code = supervise(
        ib,
        &req,
        &mut || child.try_wait().map(|o| o.map(|st| st.code())),
        &|| beat(cid, "started"),
        600,
        Duration::from_secs(1),
    )?;
    // Once started, a knock is delivered at most once: a failing CLI is not
    // retried (that would loop on a deterministic failure); its knocks go to
    // failed/ for inspection.
    if code != Some(0) {
        move_files(ib, &req_files(&req), "done", "failed");
    }
    audit(
        &dir,
        json!({"event": "exit", "id": id, "time": now(), "exit_code": code}),
    );
    let _ = fs::remove_file(run_path(ib));
    let _ = fs::remove_file(req_path(ib));
    Ok(())
}

/// Poll the launched process until it exits. A failed status query is not a
/// failed exit: keep polling (and heartbeating). After `max_errors` in a row
/// the state is unknowable, so the knocks go to `failed/` with an audit line.
fn supervise(
    ib: &Inbox,
    req: &Value,
    poll: &mut dyn FnMut() -> std::io::Result<Option<Option<i32>>>,
    beat: &dyn Fn(),
    max_errors: u32,
    pause: Duration,
) -> R<Option<i32>> {
    let mut errors = 0u32;
    loop {
        match poll() {
            Ok(Some(code)) => return Ok(code),
            Ok(None) => errors = 0,
            Err(e) => {
                errors += 1;
                if errors > max_errors {
                    move_files(ib, &req_files(req), "done", "failed");
                    audit(
                        &inbox_dir(ib),
                        json!({"event": "wait_error", "id": req["id"], "time": now(), "error": e.to_string()}),
                    );
                    let _ = fs::remove_file(run_path(ib));
                    let _ = fs::remove_file(req_path(ib));
                    return Err(format!("lost track of the launched process: {e}"));
                }
            }
        }
        beat();
        std::thread::sleep(pause);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("knockd-launch-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn inbox(home: &Path, p: OnKnock) -> Inbox {
        let ib = Inbox {
            label: "codex".into(),
            callback_url: "https://h/knock/codex".into(),
            secret_path: home.join("secret.txt"),
            spool: home.join("spool"),
            primary: true,
            on_knock: Some(p),
            poll: None,
        };
        ensure_dirs(&ib.spool).unwrap();
        ib
    }

    fn profile() -> OnKnock {
        OnKnock {
            members: vec!["boss".into()],
            cwd: Some("/work".into()),
            grace_secs: Some(0),
            ..Default::default()
        }
    }

    fn knock(ib: &Inbox, id: &str, from: &str, msg: &str) {
        let v = json!({"eventId": id, "timestamp": "123", "data": {"from": {"label": from},
            "reply": {"label": from}, "correlation_id": format!("c-{id}"), "message": msg}});
        spool(&ib.spool, id, &v).unwrap();
    }

    fn fake(calls: &RefCell<u32>) -> impl Fn(&Inbox, &OnKnock) -> R<()> + '_ {
        move |_, _| {
            *calls.borrow_mut() += 1;
            Ok(())
        }
    }

    #[test]
    fn membership() {
        let p = profile();
        assert!(is_member(&p, &json!({"data": {"from": {"label": "boss"}}})));
        assert!(!is_member(&p, &json!({"data": {"from": {"label": "eve"}}})));
        assert!(!is_member(&p, &json!({"data": {"from": {}}})));
        assert!(!is_member(
            &OnKnock::default(),
            &json!({"data": {"from": {"label": "boss"}}})
        ));
    }

    #[test]
    fn spec_from_json_and_fallback() {
        let p = OnKnock {
            cli: Some("codex".into()),
            cwd: Some("/d".into()),
            ..Default::default()
        };
        let plain = parse_knock(
            "a.json",
            &json!({"data": {"from": {"label": "boss"}, "message": "just do it"}}),
        );
        let s = resolve(&p, &plain);
        assert_eq!(
            (s.cli.as_str(), s.cwd.as_str(), s.mode.as_str()),
            ("codex", "/d", "fresh")
        );
        assert_eq!(plain.prompt, "just do it");

        let msg = r#"{"launch":{"cwd":"/r","cli":"claude","mode":"resume","session":"S1","permission_mode":"plan","prompt":"review pr","context":["o/r#4"]}}"#;
        let k = parse_knock(
            "b.json",
            &json!({"data": {"from": {"label": "boss"}, "message": msg}}),
        );
        let s = resolve(&p, &k);
        assert_eq!(
            (
                s.cli.as_str(),
                s.mode.as_str(),
                s.session.as_deref(),
                s.permission_mode.as_str(),
                s.cwd.as_str()
            ),
            ("claude", "resume", Some("S1"), "plan", "/r")
        );
        assert_eq!((k.prompt.as_str(), k.context.len()), ("review pr", 1));

        let fenced = "Please look.\n```json\n{\"launch\":{\"mode\":\"continue\"}}\n```\nThanks";
        let k = parse_knock(
            "c.json",
            &json!({"data": {"from": {"label": "boss"}, "message": fenced}}),
        );
        assert_eq!(resolve(&p, &k).mode, "continue");
        assert!(k.prompt.contains("Please look.") && !k.prompt.contains("launch"));

        // bad values fall back; resume without a session degrades to continue
        let k = parse_knock(
            "d.json",
            &json!({"data": {"message": r#"{"launch":{"cli":"rm","mode":"resume"}}"#}}),
        );
        let s = resolve(&p, &k);
        assert_eq!((s.cli.as_str(), s.mode.as_str()), ("codex", "continue"));
    }

    #[test]
    fn argv_templates() {
        let p = OnKnock::default();
        let mut s = Spec {
            cwd: "/w".into(),
            cli: "claude".into(),
            mode: "fresh".into(),
            session: Some("S".into()),
            permission_mode: "plan".into(),
        };
        let tricky = "a {session} \"q\" && calc";
        assert_eq!(
            build_argv(&p, &s, tricky).unwrap(),
            ["claude", "-p", tricky, "--permission-mode", "plan"]
        );
        s.mode = "resume".into();
        assert_eq!(
            build_argv(&p, &s, "x").unwrap()[..3],
            ["claude", "--resume", "S"]
        );
        s.mode = "continue".into();
        assert_eq!(
            build_argv(&p, &s, "x").unwrap()[..2],
            ["claude", "--continue"]
        );
        s.cli = "codex".into();
        s.mode = "fresh".into();
        assert_eq!(build_argv(&p, &s, "x").unwrap(), ["codex", "exec", "x"]);
        let mut o = OnKnock::default();
        o.templates.insert(
            "codex.fresh".into(),
            v(&["C:\\bin\\codex.exe", "exec", "--cd", "{cwd}", "{prompt}"]),
        );
        assert_eq!(
            build_argv(&o, &s, "x").unwrap(),
            ["C:\\bin\\codex.exe", "exec", "--cd", "/w", "x"]
        );
        s.cli = "claude".into();
        s.mode = "nope".into();
        assert!(build_argv(&p, &s, "x").is_err());
    }

    #[test]
    fn launch_only_without_listener_and_stale_listener() {
        let home = tmp("listener");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let at = now();
        // live listener: nothing happens, knock stays spooled
        let hb = Listener::new(&ib);
        hb.beat();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::ListenerLive
        );
        assert_eq!((*calls.borrow(), count(&ib.spool.join("new"))), (0, 1));
        // the same heartbeat, 60s later, is stale -> launch (a crashed waiter never cleans up)
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 60).unwrap(),
            Outcome::Launched(1)
        );
        assert_eq!(*calls.borrow(), 1);
        let req: Value = serde_json::from_slice(&fs::read(req_path(&ib)).unwrap()).unwrap();
        let prompt = req["argv"][2].as_str().unwrap();
        assert!(prompt.contains("Knock from boss via knockd inbox codex (correlation c-e1, event e1, 123). boss asks: hi."));
        assert!(prompt.contains("Reply by knock_send to boss with correlation_id c-e1."));
        assert_eq!(req["spec"]["cwd"], "/work");
    }

    #[test]
    fn non_members_never_launch() {
        let home = tmp("nonmember");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "eve", "hi");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Idle
        );
        assert_eq!(*calls.borrow(), 0);
        assert_eq!(count(&ib.spool.join("new")), 1);
    }

    #[test]
    fn single_flight_relaunch_and_no_replay() {
        let home = tmp("flight");
        let ib = inbox(&home, profile());
        let calls = RefCell::new(0);
        let at = now();
        knock(&ib, "e1", "boss", "one");
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::Launched(1)
        );
        // handed-off knock is in done/: a later `wait` does not replay it
        let mut out = Vec::new();
        assert_eq!(drain(&ib.spool, false, |l| out.push(l)).unwrap(), 0);
        // new knocks stay spooled while the launch is in flight
        knock(&ib, "e2", "boss", "two");
        knock(&ib, "e3", "boss", "three");
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 5).unwrap(),
            Outcome::InFlight
        );
        assert_eq!((*calls.borrow(), count(&ib.spool.join("new"))), (1, 2));
        // runner finished (request + marker removed): relaunch with everything pending
        fs::remove_file(req_path(&ib)).unwrap();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 10).unwrap(),
            Outcome::Launched(2)
        );
        let req: Value = serde_json::from_slice(&fs::read(req_path(&ib)).unwrap()).unwrap();
        let prompt = req["argv"][2].as_str().unwrap();
        assert!(prompt.contains("asks: two.") && prompt.contains("asks: three."));
        assert_eq!(*calls.borrow(), 2);
        assert_eq!(count(&ib.spool.join("new")), 0);
    }

    #[test]
    fn differing_specs_launch_separately() {
        let home = tmp("groups");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", r#"{"launch":{"cwd":"/a"}}"#);
        knock(&ib, "e2", "boss", r#"{"launch":{"cwd":"/b"}}"#);
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Launched(1)
        );
        assert_eq!(count(&ib.spool.join("new")), 1);
    }

    #[test]
    fn stale_request_returns_knocks_and_failed_trigger_restores() {
        let home = tmp("stale");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let at = now();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::Launched(1)
        );
        // runner never started: after the start grace the knock is restored, then backed off
        let t1 = at + START_GRACE_SECS + 5;
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), t1).unwrap(),
            Outcome::Backoff
        );
        assert_eq!((count(&ib.spool.join("new")), *calls.borrow()), (1, 1));
        // ...and relaunched once the 90 s backoff has passed
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), t1 + 91).unwrap(),
            Outcome::Launched(1)
        );
        assert_eq!(*calls.borrow(), 2);
        // trigger failure puts knocks back and leaves no request
        let home2 = tmp("trigfail");
        let ib2 = inbox(&home2, profile());
        knock(&ib2, "e1", "boss", "hi");
        let bad = |_: &Inbox, _: &OnKnock| -> R<()> { Err("boom".into()) };
        assert!(try_launch(&home2, &ib2, &bad, now()).is_err());
        assert_eq!(
            (count(&ib2.spool.join("new")), req_path(&ib2).exists()),
            (1, false)
        );
    }

    #[test]
    fn runner_executes_request_and_audits_without_secrets() {
        let home = tmp("runner");
        fs::write(home.join("secret.txt"), "whsec_TOPSECRETVALUE").unwrap();
        let mut p = profile();
        p.cwd = Some(home.to_string_lossy().to_string());
        // fake CLI: the test binary itself, run harmlessly with --help-ish args
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        p.templates.insert(
            "claude.fresh".into(),
            vec![exe, "--list".into(), "--format".into(), "terse".into()],
        );
        let ib = inbox(&home, p);
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Launched(1)
        );
        run_request(&ib).unwrap();
        assert!(!req_path(&ib).exists() && !run_path(&ib).exists());
        let log = fs::read_to_string(home.join("launches.jsonl")).unwrap();
        assert!(
            log.contains("\"event\":\"launch\"")
                && log.contains("\"event\":\"exit\"")
                && log.contains("\"exit_code\":0")
        );
        assert!(log.contains("\"e1\"") && log.contains("boss"));
        assert!(!log.contains("TOPSECRETVALUE") && !log.contains("whsec_"));
        assert!(last_launch(&ib).unwrap().contains("exit 0"));
    }

    fn audit_events(home: &Path) -> Vec<String> {
        fs::read_to_string(home.join("launches.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .map(|v| v["event"].as_str().unwrap_or("").to_string())
            .collect()
    }

    fn profile_with_cli(home: &Path, argv: Vec<String>) -> OnKnock {
        let mut p = profile();
        p.cwd = Some(home.to_string_lossy().to_string());
        p.templates.insert("claude.fresh".into(), argv);
        p
    }

    #[test]
    fn spawn_failure_restores_retries_then_gives_up() {
        let home = tmp("spawnfail");
        let ib = inbox(
            &home,
            profile_with_cli(&home, v(&["definitely-not-a-real-cli-xyz", "{prompt}"])),
        );
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let mut t = now();
        for attempt in 1..=3u32 {
            assert_eq!(
                try_launch(&home, &ib, &fake(&calls), t).unwrap(),
                Outcome::Launched(1),
                "attempt {attempt}"
            );
            assert!(run_request(&ib).is_err());
            if attempt < 3 {
                // knock is back in new/, with a backoff before the next try
                assert_eq!(count(&ib.spool.join("new")), 1);
                // (run_request stamps the real clock, so probe relative to it)
                assert_eq!(
                    try_launch(&home, &ib, &fake(&calls), now() + 1).unwrap(),
                    Outcome::Backoff
                );
                t = now() + 90 * (1 << (attempt - 1)) + 5;
            }
        }
        // third failure: abandoned to failed/, not replayed
        assert_eq!(
            (
                count(&ib.spool.join("new")),
                count(&ib.spool.join("failed"))
            ),
            (0, 1)
        );
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), t + 1000).unwrap(),
            Outcome::Idle
        );
        let ev = audit_events(&home);
        assert_eq!(ev.iter().filter(|e| *e == "spawn_failed").count(), 3);
    }

    #[test]
    fn nonzero_exit_goes_to_failed_not_replayed() {
        let home = tmp("exitfail");
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let ib = inbox(
            &home,
            profile_with_cli(&home, vec![exe, "--no-such-flag-zzz".into()]),
        );
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Launched(1)
        );
        run_request(&ib).unwrap();
        assert_eq!(
            (
                count(&ib.spool.join("new")),
                count(&ib.spool.join("failed"))
            ),
            (0, 1)
        );
        let log = fs::read_to_string(home.join("launches.jsonl")).unwrap();
        assert!(log.contains("\"event\":\"exit\"") && !log.contains("\"exit_code\":0"));
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now() + 500).unwrap(),
            Outcome::Idle
        );
        assert_eq!(*calls.borrow(), 1);
    }

    #[test]
    fn handoff_is_all_or_nothing() {
        let home = tmp("handoff");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "a");
        knock(&ib, "e2", "boss", "b");
        // a waiter took e1 first: it is dropped, the rest proceeds
        fs::remove_file(ib.spool.join("new/e1.json")).unwrap();
        let moved = handoff(&ib, &["e1.json".into(), "e2.json".into()]).unwrap();
        assert_eq!(moved, ["e2.json"]);
        // a hard failure on the second file restores the first
        knock(&ib, "e3", "boss", "c");
        knock(&ib, "e4", "boss", "d");
        fs::create_dir_all(ib.spool.join("done/e4.json")).unwrap(); // makes that rename fail
        assert!(handoff(&ib, &["e3.json".into(), "e4.json".into()]).is_err());
        assert!(ib.spool.join("new/e3.json").exists() && !ib.spool.join("done/e3.json").exists());
        // nothing left after a race: no launch
        let calls = RefCell::new(0);
        let home2 = tmp("handoff2");
        let ib2 = inbox(&home2, profile());
        knock(&ib2, "e1", "boss", "a");
        // request file location blocked: write fails, knock restored, nothing stays in done/
        fs::create_dir_all(req_path(&ib2)).unwrap();
        assert!(try_launch(&home2, &ib2, &fake(&calls), now()).is_err());
        assert_eq!(
            (
                count(&ib2.spool.join("new")),
                count(&ib2.spool.join("done")),
                *calls.borrow()
            ),
            (1, 0, 0)
        );
    }

    #[test]
    fn listener_hold_release_and_two_waiters() {
        let home = tmp("hold");
        let ib = inbox(&home, profile());
        let at = now();
        let a = Listener::with_id(&ib, "1");
        let mut b = Listener::with_id(&ib, "2");
        a.beat();
        b.beat();
        drop(a); // one waiter exiting must not remove the other's liveness
        assert!(listener_live(&ib, at));
        // b got a knock: held for 600 s instead of being deleted
        b.hold(600);
        drop(b);
        assert!(listener_live(&ib, at + 300));
        knock(&ib, "e1", "boss", "while the agent works");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 300).unwrap(),
            Outcome::ListenerLive
        );
        assert_eq!(*calls.borrow(), 0);
        // hold expires -> launch
        assert!(!listener_live(&ib, at + 700));
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 700).unwrap(),
            Outcome::Launched(1)
        );
        // explicit release
        let mut c = Listener::with_id(&ib, "3");
        c.hold(600);
        assert!(listener_live(&ib, at));
        assert_eq!(release(&ib), 1);
        assert!(!listener_live(&ib, at));
    }

    #[test]
    fn runner_that_never_starts_backs_off_then_fails() {
        let home = tmp("neverstart");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let mut t = now();
        let mut backoffs = Vec::new();
        for _ in 0..3 {
            assert_eq!(
                try_launch(&home, &ib, &fake(&calls), t).unwrap(),
                Outcome::Launched(1)
            );
            t += START_GRACE_SECS + 1; // runner never wrote its marker
            let o = try_launch(&home, &ib, &fake(&calls), t).unwrap();
            if let Some(n) = fs::read(retry_path(&ib))
                .ok()
                .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
            {
                backoffs.push(n["next_at"].as_u64().unwrap() - t);
            }
            assert!(matches!(o, Outcome::Backoff | Outcome::Idle));
            t += 1000;
        }
        assert_eq!(backoffs, [90, 180]);
        assert_eq!(
            (
                count(&ib.spool.join("failed")),
                count(&ib.spool.join("new"))
            ),
            (1, 0)
        );
        assert_eq!(*calls.borrow(), 3);
    }

    #[test]
    fn trigger_is_opt_in() {
        let mut p = profile();
        p.trigger = Some(v(&["calc.exe", "{label}"]));
        assert_eq!(trigger_plan(&p, "codex").unwrap(), ["calc.exe", "codex"]);
        assert!(trigger_plan(&profile(), "codex").is_none());
    }

    #[test]
    fn audit_rotates() {
        let home = tmp("rotate");
        let f = home.join("launches.jsonl");
        fs::write(&f, vec![b'x'; 100]).unwrap();
        rotate_if_big(&f, 1000);
        assert!(f.exists());
        rotate_if_big(&f, 50);
        assert!(!f.exists() && home.join("launches.jsonl.1").exists());
        fs::write(&f, b"new").unwrap();
        fs::write(home.join("launches.jsonl.1"), b"stale-old").unwrap();
        fs::write(&f, vec![b'y'; 100]).unwrap();
        rotate_if_big(&f, 50);
        assert_eq!(
            fs::read(home.join("launches.jsonl.1")).unwrap(),
            vec![b'y'; 100]
        );
    }

    #[test]
    fn stale_marker_with_live_pid_is_not_lost() {
        let home = tmp("alive");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let at = now();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::Launched(1)
        );
        // runner started long ago (heartbeat stale), but its pid is alive (us)
        let marker = |pid: u32| {
            write_atomic(
                &run_path(&ib),
                json!({"pid": pid, "runner_pid": pid, "ts": at - 1000, "id": "x"})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap()
        };
        marker(std::process::id());
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at + 500).unwrap(),
            Outcome::InFlight
        );
        assert_eq!(count(&ib.spool.join("failed")), 0);
        // a dead pid: declared lost, knocks to failed/
        let mut dead = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let dead_pid = dead.id();
        dead.wait().unwrap();
        assert!(!pid_alive(dead_pid));
        marker(dead_pid);
        assert_ne!(
            try_launch(&home, &ib, &fake(&calls), at + 500).unwrap(),
            Outcome::InFlight
        );
        assert_eq!(count(&ib.spool.join("failed")), 1);
        assert!(audit_events(&home).contains(&"runner_lost".to_string()));
    }

    #[test]
    fn listener_scan_ignores_links_and_odd_names() {
        let home = tmp("links");
        let ib = inbox(&home, profile());
        let outside = tmp("links-outside");
        fs::write(outside.join("99.json"), b"{\"until\":1}").unwrap();
        fs::write(outside.join("keep.txt"), b"x").unwrap();
        let d = listeners_dir(&ib);
        // odd names in a real listeners dir are never touched
        ensure_dir_safe(&d).unwrap();
        fs::write(d.join("keep.txt"), b"x").unwrap();
        fs::write(d.join("1.json.bak"), b"x").unwrap();
        fs::write(d.join("7.json"), json!({"until": 5}).to_string()).unwrap();
        assert!(!listener_live(&ib, now()));
        assert!(
            d.join("keep.txt").exists()
                && d.join("1.json.bak").exists()
                && !d.join("7.json").exists()
        );
        // a planted link in place of the directory is not followed
        fs::remove_dir_all(&d).unwrap();
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&d)
            .arg(&outside)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &d).is_ok();
        if linked {
            assert!(!listener_live(&ib, now()));
            assert_eq!(release(&ib), 0);
            assert!(
                outside.join("99.json").exists(),
                "target of the link untouched"
            );
            assert!(ensure_dir_safe(&d).is_err());
            assert!(ensure_dir_safe(&d.join("sub")).is_err());
        }
    }

    #[test]
    fn output_log_failure_is_retried_not_lost() {
        let home = tmp("outlog");
        let ib = inbox(&home, profile_with_cli(&home, v(&["whatever", "{prompt}"])));
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Launched(1)
        );
        fs::create_dir_all(home.join("launch-output.log")).unwrap(); // makes the open fail
        assert!(run_request(&ib).is_err());
        assert_eq!(
            (
                count(&ib.spool.join("new")),
                count(&ib.spool.join("failed"))
            ),
            (1, 0)
        );
        assert!(!req_path(&ib).exists() && !run_path(&ib).exists());
    }

    #[test]
    fn concurrent_audit_appends_keep_every_line() {
        let home = tmp("auditlock");
        let hs: Vec<_> = (0..8)
            .map(|t| {
                let h = home.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        audit(&h, json!({"event": "x", "t": t, "i": i}));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(
            fs::read_to_string(home.join("launches.jsonl"))
                .unwrap()
                .lines()
                .count(),
            200
        );
    }

    #[test]
    fn marker_from_before_serve_start_is_not_trusted() {
        let home = tmp("reboot");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let at = now();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::Launched(1)
        );
        // marker names a live pid (reused by an unrelated process after a reboot)
        let old = at - 5000;
        write_atomic(&run_path(&ib), json!({"pid": std::process::id(), "runner_pid": std::process::id(), "ts": old, "id": "x", "phase": "started"}).to_string().as_bytes()).unwrap();
        // serve started after the marker was last written -> dead, not wedged
        assert!(!in_flight_since(&home, &ib, at + 100, at - 10));
        assert_eq!(count(&ib.spool.join("failed")), 1);
    }

    #[test]
    fn death_before_spawn_is_retried_not_failed() {
        let home = tmp("prespawn");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        let at = now();
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), at).unwrap(),
            Outcome::Launched(1)
        );
        let mut dead = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = dead.id();
        dead.wait().unwrap();
        write_atomic(
            &run_path(&ib),
            json!({"pid": pid, "runner_pid": pid, "ts": at - 1000, "id": "x", "phase": "starting"})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert!(!in_flight_since(&home, &ib, at + 500, 0));
        assert_eq!(
            (
                count(&ib.spool.join("new")),
                count(&ib.spool.join("failed"))
            ),
            (1, 0)
        );
        assert!(audit_events(&home).contains(&"not_started".to_string()));
    }

    #[test]
    fn many_wait_errors_move_knocks_to_failed() {
        let home = tmp("waiterr");
        let ib = inbox(&home, profile());
        knock(&ib, "e1", "boss", "hi");
        let calls = RefCell::new(0);
        assert_eq!(
            try_launch(&home, &ib, &fake(&calls), now()).unwrap(),
            Outcome::Launched(1)
        );
        let req: Value = serde_json::from_slice(&fs::read(req_path(&ib)).unwrap()).unwrap();
        let mut n = 0;
        let r = supervise(
            &ib,
            &req,
            &mut || {
                n += 1;
                Err(std::io::Error::other("boom"))
            },
            &|| {},
            5,
            Duration::ZERO,
        );
        assert!(r.is_err() && n == 6);
        assert_eq!(
            (
                count(&ib.spool.join("new")),
                count(&ib.spool.join("failed"))
            ),
            (0, 1)
        );
        assert!(audit_events(&home).contains(&"wait_error".to_string()));
        // transient errors then a normal exit are fine
        let mut seq = vec![
            Ok(Some(Some(0))),
            Err(std::io::Error::other("x")),
            Err(std::io::Error::other("x")),
        ];
        let r = supervise(
            &ib,
            &req,
            &mut || seq.pop().unwrap(),
            &|| {},
            5,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(r, Some(0));
    }
}
