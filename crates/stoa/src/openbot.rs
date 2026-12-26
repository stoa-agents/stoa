//! OpenBot module scaffold (feature `openbot`): module boundary, namespaced
//! tool names, per-module scope, and the host transport boundary.
//!
//! Behaviour implemented here: MCP tools are exposed, a pinned-host policy
//! (fingerprint, send_to / channel_send_to allowlists, per-host operation
//! grants) is enforced, send receipts are kept in SQLite, and every host
//! call is delegated to a Node subprocess (`openbot-peer.mjs`) over
//! stdin/stdout JSON: `{op, hostId, fingerprint, token, ...}` -> `{result}`
//! or `{error}`. The Node peer talks to the account service and the
//! signaling service and negotiates WebRTC with the pinned host. There is
//! no plain HTTP host API.
//!
//! The module therefore covers: account session/login, a signaling client,
//! a WebRTC datachannel peer with fingerprint pinning, a policy engine,
//! channel event subscriptions and ~45 tools. The boundary is namespaced
//! `openbot.*` tools gated by the `openbot` scope, and a `HostTransport`
//! whose one implementation speaks the subprocess JSON protocol above, so
//! the Node peer is driven from Rust and can be replaced later without
//! touching the tool layer.
//!
//! Phase 1: the pinned-host policy engine (`Policy`, `permit`,
//! `visible`, `require_grant`, and the pre-transport half of a core call)
//! and the core read tools it unblocks are implemented below with unit tests
//! covering the grant and receipt matrices. The WebRTC peer
//! stays a sidecar (a deliberate decision): the Node peer is driven
//! through `NativePeerTransport`, not reimplemented.
//!
//! Phase 2: the send receipts/dedup store (`OpenBotStore`, reservation
//! before I/O, digest binding, `scrub_receipt`) with `send` /
//! `channel_send` wired through it, and the channel-events feed
//! (snapshot diffing + durable change feed + `read_channel_events`)
//! whose changes also publish as the `openbot.channel_changed` MCP
//! Events type (registered in the knock module's generic catalog).
//!
//! Phase 3: all 48 grant-gated operations tools.
//!
//! Phase 4: the persistent peer watch jobs (`WatchSupervisor`: one
//! long-lived framed peer process per pinned host, snapshots folded
//! into the feed as they arrive, framed-call multiplexing for
//! dispatch, reconnect/backoff, roster probes, fail-closed status)
//! and the account session surface (`check_service` status
//! reporting, the operator `login` flow, session establishment via
//! credential_ref only). Remaining: the phase-5
//! end-to-end comparison against a live peer setup.
//!
//! Watch resilience (round 3): watches can flap —
//! established peer connections drop (`remote_failed`) and reconnect
//! attempts fail (`connect_failed`) while a standalone one-shot peer
//! connects in ~1s. Dispatch therefore no longer burns the whole
//! call budget in the watch readiness wait: a host-dependent call
//! whose watch peer is not ready after a short grace falls back to
//! a one-shot peer call inside the same budget (the framed command
//! was never written, so receipts/dedup semantics are untouched),
//! and the watch reconnect backoff resets on every successful
//! connect with a lower cap, so a dropped watch recovers in
//! seconds instead of minutes.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

use crate::opencode::OcError;

/// Live core tools, namespaced for the single
/// surface. `openbot.list_agents` vs the existing bare `list_agents`
/// (OpenCode) is exactly the collision namespacing exists for.
pub const CORE_TOOLS: &[&str] = &[
    "openbot.list_hosts",
    "openbot.list_agents",
    "openbot.list_threads",
    "openbot.read_messages",
    "openbot.list_channels",
    "openbot.read_channel",
    "openbot.list_channel_tasks",
    "openbot.read_channel_events",
    "openbot.send_channel_message",
    "openbot.send_message",
];

/// Grant-gated operations tools (reads plus writes),
/// visible per host policy. Added in phase 3
///: reads forward through the policy gate, writes reuse
/// the receipt store; see validate_operation_args / run_operation.
pub const OPERATIONS_TOOLS: &[&str] = &[
    "openbot.get_host_status",
    "openbot.list_agent_activity",
    "openbot.get_agent_profile",
    "openbot.list_models",
    "openbot.get_usage",
    "openbot.list_agent_skills",
    "openbot.list_attention",
    "openbot.list_pending_questions",
    "openbot.list_agent_waits",
    "openbot.list_queue",
    "openbot.list_archived_threads",
    "openbot.read_message_page",
    "openbot.list_routines",
    "openbot.read_routine",
    "openbot.list_routine_runs",
    "openbot.list_webhook_activity",
    "openbot.list_workflows",
    "openbot.read_workflow",
    "openbot.list_workflow_runs",
    "openbot.read_workflow_run",
    "openbot.read_pending_approval",
    "openbot.read_agent_instructions",
    "openbot.respond_to_approval",
    "openbot.answer_question",
    "openbot.update_agent_instructions",
    "openbot.update_agent_profile",
    "openbot.cancel_wait",
    "openbot.start_thread",
    "openbot.control_thread",
    "openbot.rename_thread",
    "openbot.control_turn",
    "openbot.control_queued_message",
    "openbot.reorder_queue",
    "openbot.control_channel_task",
    "openbot.update_channel",
    "openbot.set_channel_archived",
    "openbot.set_workflow_paused",
    "openbot.start_workflow",
    "openbot.stop_workflow_run",
    "openbot.retry_workflow_step",
    "openbot.decide_workflow_step",
    "openbot.create_routine",
    "openbot.update_routine",
    "openbot.test_routine",
    "openbot.delete_routine",
    "openbot.create_agent",
    "openbot.create_channel",
    "openbot.broadcast_channel_message",
];

/// Preflight refusal codes: raised before any remote
/// mutation, safe to surface as-is.
fn refusal_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "unsupported" => "The pinned peer did not negotiate the required capability.",
        "stale_review" => {
            "The reviewed state changed or the exact target is missing. Read it again."
        }
        "scope_denied" => {
            "Target or input is outside the grant. Inspect the exact target and host policy."
        }
        "manual_required" => "This request needs review in OpenBot. No response was submitted.",
        _ => return None,
    })
}

/// Other peer error codes: the call may or may not have
/// landed; never retry a write on these with a fresh request id.
fn error_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "host_mismatch" => {
            "Host absent or its public key changed. Check the device before updating the pin."
        }
        "cursor_missing" => {
            "Message is outside the current snapshot. Inspect recent history before proceeding."
        }
        "write_denied" => {
            "The room is archived, the recipient is not a member, or the send was refused."
        }
        "wrong_agent" => "OpenBot returned the wrong agent.",
        "connect_failed" => "Peer connection failed. Check host availability and Signal.",
        "endpoint_not_configured" => ENDPOINTS_NOT_CONFIGURED,
        "unexpected_signal" => "Signal endpoint does not match the configured endpoint.",
        "threads_unsupported" => "This server cannot negotiate threads.",
        "incompatible" => "Host and client need compatible releases.",
        "request_failed" => "OpenBot refused or failed the request.",
        "invalid_response" => "OpenBot returned an incompatible response.",
        _ => return None,
    })
}

#[derive(Debug)]
pub enum OpenBotError {
    NotConfigured(String),
    Refused(String),
    Unavailable(String),
    /// A receipted send/write whose outcome is unknown (surfaced as the
    /// "Delivery uncertain" / "Outcome uncertain" errors). The
    /// reservation stays in the store; the send is never automatically
    /// repeated. Message surfaces as-is, like a refusal.
    Uncertain(String),
}

impl std::fmt::Display for OpenBotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenBotError::NotConfigured(m) => write!(f, "openbot module not configured: {m}"),
            OpenBotError::Refused(m) => write!(f, "{m}"),
            OpenBotError::Unavailable(m) => write!(f, "openbot adapter unavailable: {m}"),
            OpenBotError::Uncertain(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for OpenBotError {}

impl OpenBotError {
    pub fn kind(&self) -> &'static str {
        match self {
            OpenBotError::NotConfigured(_) => "not_configured",
            OpenBotError::Refused(_) => "refused",
            OpenBotError::Unavailable(_) => "unavailable",
            OpenBotError::Uncertain(_) => "uncertain",
        }
    }
}

/// One host call: query JSON in, result JSON out. The tool layer depends on
/// this trait only; the WebRTC peer can replace the subprocess later.
pub trait HostTransport: Send + Sync {
    fn call<'a>(
        &'a self,
        query: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>>;
}

/// Drives the existing Node peer over the subprocess JSON protocol: no
/// shell, no inherited cloud credentials (PATH only), query on stdin, one
/// JSON answer on stdout, 50s cap, token never in argv or logs.
pub struct NativePeerTransport {
    pub binary: PathBuf,
    pub timeout: Duration,
    endpoints: EndpointSource,
}

impl NativePeerTransport {
    pub fn new(binary: PathBuf, endpoints: EndpointSource) -> Self {
        NativePeerTransport {
            binary,
            timeout: Duration::from_secs(50),
            endpoints,
        }
    }
}

/// The OpenBot account API and signal endpoints. Deployment configuration,
/// never defaulted: the operator seeds them from the environment and can
/// change them with `admin.set_setting`; they reach the peer at spawn time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpoints {
    pub api_url: String,
    pub signal_url: String,
}

/// Read per peer spawn so an admin change applies to the next call.
pub type EndpointSource =
    std::sync::Arc<dyn Fn() -> Result<PeerEndpoints, OpenBotError> + Send + Sync>;

pub const ENDPOINTS_NOT_CONFIGURED: &str = "OpenBot is disabled until its endpoints are set: \
     STOA_OPENBOT_API_URL and STOA_OPENBOT_SIGNAL_URL (or admin.set_setting \
     openbot_api_url and openbot_signal_url)";

/// Endpoints stored as database settings.
pub fn endpoints_from_db(db: std::sync::Arc<crate::db::Db>) -> EndpointSource {
    use crate::registry::{SETTING_OPENBOT_API_URL, SETTING_OPENBOT_SIGNAL_URL};
    std::sync::Arc::new(move || {
        match (
            db.setting(SETTING_OPENBOT_API_URL),
            db.setting(SETTING_OPENBOT_SIGNAL_URL),
        ) {
            (Some(api_url), Some(signal_url)) => Ok(PeerEndpoints {
                api_url,
                signal_url,
            }),
            _ => Err(OpenBotError::NotConfigured(ENDPOINTS_NOT_CONFIGURED.into())),
        }
    })
}

/// Peer processes get a cleared environment plus PATH and their endpoints.
fn peer_command(binary: &std::path::Path, endpoints: &PeerEndpoints) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("node");
    cmd.arg(binary)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("STOA_OPENBOT_API_URL", &endpoints.api_url)
        .env("STOA_OPENBOT_SIGNAL_URL", &endpoints.signal_url)
        .kill_on_drop(true);
    cmd
}

/// Decode a peer answer `{result}` / `{error}` per the peer protocol.
/// Pure, so it is unit-testable without a peer.
pub fn decode_answer(answer: &Value) -> Result<Value, OpenBotError> {
    if let Some(result) = answer.get("result") {
        return Ok(result.clone());
    }
    let code = answer
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if let Some(message) = refusal_message(code) {
        return Err(OpenBotError::Refused(message.into()));
    }
    match error_message(code) {
        Some(message) => Err(OpenBotError::Unavailable(match failure_class(answer) {
            Some(class) if code == "request_failed" => format!("{message} Failure: {class}."),
            _ => message.into(),
        })),
        None => Err(OpenBotError::Unavailable(
            "Remote call failed. Check login and connectivity.".into(),
        )),
    }
}

/// The failure class of a refused peer request: the HTTP status, or the
/// fixed `transport` class. The peer never sends the response body, and
/// only these two shapes are shown.
fn failure_class(answer: &Value) -> Option<String> {
    if let Some(status) = answer
        .get("httpStatus")
        .and_then(Value::as_u64)
        .filter(|s| (400..=599).contains(s))
    {
        return Some(format!("HTTP {status}"));
    }
    match answer.get("failureClass").and_then(Value::as_str) {
        Some("transport") => Some("transport".into()),
        _ => None,
    }
}

/// Id pattern: `^[A-Za-z0-9_-][A-Za-z0-9._:@-]{0,127}$`.
fn is_valid_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'-';
    first_ok
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

/// Digest pattern: `^[0-9a-f]{64}$`.
fn is_valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const AGENT_GRANTS: &[&str] = &[
    "work",
    "routines",
    "profile",
    "instructions",
    "edit_instructions",
    "answers",
    "approvals",
    "decisions",
];
const CHANNEL_GRANTS: &[&str] = &["tasks", "routines", "settings"];
const WORKFLOW_GRANTS: &[&str] = &["control", "decisions"];

/// Per-host operation grants (operations.Operations). No wildcard, global
/// write grant or caller-supplied operation exists in the model.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationsPolicy {
    #[serde(default)]
    pub inspect: bool,
    #[serde(default)]
    pub broadcast_members: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub agents: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub channels: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub workflows: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub create_agent_names: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub create_channel_members: std::collections::BTreeSet<String>,
}

impl OperationsPolicy {
    /// Union of two grant sets: a caller holds everything either grants.
    pub fn merge(&mut self, other: &OperationsPolicy) {
        self.inspect |= other.inspect;
        merge_grant_map(&mut self.broadcast_members, &other.broadcast_members);
        merge_grant_map(&mut self.agents, &other.agents);
        merge_grant_map(&mut self.channels, &other.channels);
        merge_grant_map(&mut self.workflows, &other.workflows);
        self.create_agent_names
            .extend(other.create_agent_names.iter().cloned());
        self.create_channel_members
            .extend(other.create_channel_members.iter().cloned());
    }
}

type GrantMap = std::collections::BTreeMap<String, std::collections::BTreeSet<String>>;

fn merge_grant_map(into: &mut GrantMap, from: &GrantMap) {
    for (key, values) in from {
        into.entry(key.clone())
            .or_default()
            .extend(values.iter().cloned());
    }
}

/// One pinned host: fingerprint pin plus operation grants.
/// The legacy `send_to` / `channel_send_to` allowlists are still parsed
/// (existing policy files keep loading) but are no longer consulted
/// anywhere: a send's gate is the same as a read's — an
/// authenticated caller holding the openbot scope, against a pinned
/// host — and the operations tools are governed by the per-target
/// grants in `operations` alone.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    pub fingerprint: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub operations: OperationsPolicy,
    /// Legacy per-channel send allowlist: parsed for compatibility,
    /// ignored.
    #[serde(default)]
    pub channel_send_to: std::collections::BTreeSet<String>,
    /// Legacy per-agent send allowlist: parsed for compatibility,
    /// ignored.
    #[serde(default)]
    pub send_to: std::collections::BTreeSet<String>,
}

fn default_true() -> bool {
    true
}

/// The pinned-host policy document document: `{"hosts": {…}}`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, HostPolicy>,
}

impl Policy {
    /// Parse + validate strictly (patterns, grant
    /// literal sets, unknown fields rejected). Error messages name the
    /// broken rule only, never policy values.
    pub fn from_json(text: &str) -> Result<Policy, OpenBotError> {
        let policy: Policy = serde_json::from_str(text).map_err(|_| {
            OpenBotError::NotConfigured("openbot policy does not match the policy schema".into())
        })?;
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), OpenBotError> {
        let bad =
            |rule: &str| OpenBotError::NotConfigured(format!("openbot policy invalid: {rule}"));
        for (host_id, host) in &self.hosts {
            if !is_valid_id(host_id) {
                return Err(bad("host id pattern"));
            }
            if !is_valid_digest(&host.fingerprint) {
                return Err(bad("host fingerprint must be 64 lowercase hex chars"));
            }
            // send_to / channel_send_to contents are deliberately not
            // validated: the fields are ignored, so a stale
            // entry can no longer break policy loading either.
            let ops = &host.operations;
            let check_map =
                |map: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
                 grants: &[&str]|
                 -> Result<(), OpenBotError> {
                    for (key, values) in map {
                        if !is_valid_id(key) {
                            return Err(bad("grant target id pattern"));
                        }
                        for value in values {
                            if !grants.contains(&value.as_str()) {
                                return Err(bad("unknown grant literal"));
                            }
                        }
                    }
                    Ok(())
                };
            check_map(&ops.agents, AGENT_GRANTS)?;
            check_map(&ops.channels, CHANNEL_GRANTS)?;
            check_map(&ops.workflows, WORKFLOW_GRANTS)?;
            for (channel, members) in &ops.broadcast_members {
                if !is_valid_id(channel) {
                    return Err(bad("broadcast channel id pattern"));
                }
                for member in members {
                    if !is_valid_id(member) {
                        return Err(bad("broadcast member id pattern"));
                    }
                }
            }
            for id in &ops.create_channel_members {
                if !is_valid_id(id) {
                    return Err(bad("create_channel member id pattern"));
                }
            }
            for name in &ops.create_agent_names {
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.chars().count() > 80 {
                    return Err(bad("create_agent name must be 1-80 chars"));
                }
            }
        }
        Ok(())
    }
}

/// operations.INSPECT: host-level read ops granted by `inspect` alone.
pub const INSPECT_OPS: &[&str] = &[
    "get_host_status",
    "list_agent_activity",
    "get_agent_profile",
    "list_models",
    "get_usage",
    "list_agent_skills",
    "list_attention",
    "list_pending_questions",
    "list_agent_waits",
    "list_queue",
    "list_archived_threads",
    "read_message_page",
    "list_routines",
    "read_routine",
    "list_routine_runs",
    "list_webhook_activity",
    "list_workflows",
    "read_workflow",
    "list_workflow_runs",
    "read_workflow_run",
];

/// operations.AGENT: op -> required agent grant.
const AGENT_OPS: &[(&str, &str)] = &[
    ("read_pending_approval", "approvals"),
    ("respond_to_approval", "decisions"),
    ("answer_question", "answers"),
    ("read_agent_instructions", "instructions"),
    ("update_agent_instructions", "edit_instructions"),
    ("update_agent_profile", "profile"),
    ("cancel_wait", "work"),
    ("start_thread", "work"),
    ("control_thread", "work"),
    ("rename_thread", "work"),
    ("control_turn", "work"),
    ("control_queued_message", "work"),
    ("reorder_queue", "work"),
];

/// operations.CHANNEL: op -> required channel grant.
const CHANNEL_OPS: &[(&str, &str)] = &[
    ("control_channel_task", "tasks"),
    ("update_channel", "settings"),
    ("set_channel_archived", "settings"),
];

/// operations.WORKFLOW: op -> required workflow grant.
const WORKFLOW_OPS: &[(&str, &str)] = &[
    ("set_workflow_paused", "control"),
    ("start_workflow", "control"),
    ("stop_workflow_run", "control"),
    ("retry_workflow_step", "control"),
    ("decide_workflow_step", "decisions"),
];

const ROUTINE_OPS: &[&str] = &[
    "create_routine",
    "update_routine",
    "test_routine",
    "delete_routine",
];

/// Core (non-operations) ops allowed besides `hosts`.
const CORE_OPS: &[&str] = &[
    "agents",
    "threads",
    "read",
    "channels",
    "channel_read",
    "channel_tasks",
    "send",
    "channel_send",
];

fn grant_of(table: &'static [(&'static str, &'static str)], op: &str) -> Option<&'static str> {
    table.iter().find(|(name, _)| *name == op).map(|(_, g)| *g)
}

/// operations.READS = INSPECT | {read_pending_approval, read_agent_instructions}.
pub fn is_read_op(op: &str) -> bool {
    INSPECT_OPS.contains(&op) || matches!(op, "read_pending_approval" | "read_agent_instructions")
}

/// operations.WRITES = ((AGENT|CHANNEL|WORKFLOW|ROUTINE) - READS)
///                      | {create_agent, create_channel, broadcast_channel_message}.
pub fn is_write_op(op: &str) -> bool {
    if matches!(
        op,
        "create_agent" | "create_channel" | "broadcast_channel_message"
    ) {
        return true;
    }
    let in_sets = grant_of(AGENT_OPS, op).is_some()
        || grant_of(CHANNEL_OPS, op).is_some()
        || grant_of(WORKFLOW_OPS, op).is_some()
        || ROUTINE_OPS.contains(&op);
    in_sets && !is_read_op(op)
}

/// operations.TOOLS = READS | WRITES.
pub fn is_operation_tool(op: &str) -> bool {
    is_read_op(op) || is_write_op(op)
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

/// Truthiness (null, false, 0, "", [] and {} are falsy) for the JSON shapes tool args can carry.
fn arg_truthy(args: &Value, key: &str) -> bool {
    match args.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// The selected pinned host must allow the exact
/// operation and target, even on a shared server. Branch order is significant;
/// keep it as is.
pub fn permit(host: &HostPolicy, op: &str, args: &Value) -> bool {
    let policy = &host.operations;
    if !is_operation_tool(op) || !policy.inspect {
        return false;
    }
    if INSPECT_OPS.contains(&op) {
        return true;
    }
    let agent = arg_str(args, "agentId");
    let channel = arg_str(args, "channelId");
    if op == "broadcast_channel_message" {
        // The broadcast_members roster is the grant; the legacy
        // channel_send_to allowlist no longer applies.
        return channel.is_some_and(|c| {
            policy
                .broadcast_members
                .get(c)
                .is_some_and(|members| !members.is_empty())
        });
    }
    if op == "create_agent" {
        return arg_str(args, "name").is_some_and(|name| policy.create_agent_names.contains(name));
    }
    if op == "create_channel" {
        let Some(members) = args.get("members").and_then(|v| v.as_array()) else {
            return false;
        };
        if members.is_empty() {
            return false;
        }
        return members.iter().all(|m| {
            m.as_str()
                .is_some_and(|id| policy.create_channel_members.contains(id))
        });
    }
    if let Some(grant) = grant_of(WORKFLOW_OPS, op) {
        return arg_str(args, "workflowId")
            .is_some_and(|id| policy.workflows.get(id).is_some_and(|g| g.contains(grant)));
    }
    if ROUTINE_OPS.contains(&op) && arg_truthy(args, "agentId") == arg_truthy(args, "channelId") {
        return false;
    }
    if grant_of(AGENT_OPS, op).is_some()
        || (ROUTINE_OPS.contains(&op) && arg_truthy(args, "agentId"))
    {
        let empty: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let grants = agent.and_then(|id| policy.agents.get(id)).unwrap_or(&empty);
        let needed = grant_of(AGENT_OPS, op).unwrap_or("routines");
        if !grants.contains(needed) {
            return false;
        }
        if op == "respond_to_approval" && !grants.contains("approvals") {
            return false;
        }
        if op == "update_agent_instructions" && !grants.contains("instructions") {
            return false;
        }
        // Reads and writes alike are governed by the grants above;
        // the legacy send_to allowlist no longer adds a second gate
        // for writes.
        return true;
    }
    if grant_of(CHANNEL_OPS, op).is_some() || ROUTINE_OPS.contains(&op) {
        if op == "update_channel" {
            // args["changes"]["members"] defaults to [] when the
            // key is absent, but a missing "changes" itself is an error;
            // permit treats both as not permitted. Member ids are no
            // longer checked against the legacy send_to allowlist
            //; the channel grant below governs.
            let Some(changes) = args.get("changes") else {
                return false;
            };
            let members_not_array = changes
                .get("members")
                .is_some_and(|m| m.as_array().is_none());
            if members_not_array {
                return false;
            }
        }
        let needed = grant_of(CHANNEL_OPS, op).unwrap_or("routines");
        return channel.is_some_and(|c| policy.channels.get(c).is_some_and(|g| g.contains(needed)));
    }
    false
}

/// Would any current grant make this tool
/// visible on this host?
pub fn visible(host: &HostPolicy, op: &str) -> bool {
    let policy = &host.operations;
    if !policy.inspect {
        return false;
    }
    if INSPECT_OPS.contains(&op) {
        return true;
    }
    if op == "create_agent" {
        return !policy.create_agent_names.is_empty();
    }
    if op == "create_channel" {
        return !policy.create_channel_members.is_empty();
    }
    if grant_of(WORKFLOW_OPS, op).is_some() {
        return policy
            .workflows
            .keys()
            .any(|id| permit(host, op, &json!({"workflowId": id})));
    }
    let agent_side = policy
        .agents
        .keys()
        .any(|id| permit(host, op, &json!({"agentId": id, "changes": {}})));
    let channel_keys: std::collections::BTreeSet<&String> = policy
        .channels
        .keys()
        .chain(policy.broadcast_members.keys())
        .collect();
    let channel_side = channel_keys
        .iter()
        .any(|id| permit(host, op, &json!({"channelId": id, "changes": {}})));
    agent_side || channel_side
}

/// Canonical UUID check: the value must equal its own canonical
/// rendering (`str(UUID(x)) == x`), i.e. lowercase hyphenated canonical form only.
fn is_canonical_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(b)
            }
        })
}

/// Deny, or annotate the query in place
/// (canonical-UUID enforcement, broadcast roster injection, `write=true`).
pub fn require_grant(host: &HostPolicy, query: &mut Value) -> Result<(), OpenBotError> {
    let op = query
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if !permit(host, &op, query) {
        return Err(OpenBotError::Refused(
            "Operation denied for this host or target".into(),
        ));
    }
    if is_write_op(&op) {
        let key = query
            .get("clientMessageId")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !is_canonical_uuid(key) {
            return Err(OpenBotError::Refused(
                "Supply a canonical request UUID".into(),
            ));
        }
        if op == "broadcast_channel_message" {
            let channel = arg_str(query, "channelId").unwrap_or_default().to_string();
            let mut members: Vec<&String> = host
                .operations
                .broadcast_members
                .get(&channel)
                .map(|set| set.iter().collect())
                .unwrap_or_default();
            members.sort();
            query["approvedMembers"] = json!(members);
        }
        query["write"] = json!(true);
    }
    Ok(())
}

/// The pre-transport half of a core call: pin check, fingerprint
/// injection, operation grant gate, core-op allowlist, send/channel_send
/// policy. Returns the query (without the session token; the caller adds
/// it) exactly as it is handed to the peer.
pub fn prepare_query(
    policy: &Policy,
    op: &str,
    host_id: Option<&str>,
    args: Value,
) -> Result<Value, OpenBotError> {
    if op == "hosts" {
        return Ok(json!({"op": "hosts"}));
    }
    let host_id = host_id.unwrap_or_default();
    let host = policy
        .hosts
        .get(host_id)
        .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
    let mut query = match args {
        Value::Object(map) => Value::Object(map),
        _ => json!({}),
    };
    query["op"] = json!(op);
    query["hostId"] = json!(host_id);
    query["fingerprint"] = json!(host.fingerprint);
    if is_operation_tool(op) {
        require_grant(host, &mut query)?;
    } else if !CORE_OPS.contains(&op) {
        return Err(OpenBotError::Refused("Unknown operation".into()));
    }
    if op == "channel_send" {
        let text = arg_str(&query, "text").unwrap_or_default();
        if text.to_lowercase().contains("@everyone") {
            return Err(OpenBotError::Refused(
                "Use the separately granted broadcast_channel_message tool for @everyone".into(),
            ));
        }
        // No per-room allowlist: any room on a pinned host
        // may be posted to; only a missing target or an empty message
        // is refused here.
        let channel_ok = arg_str(&query, "channelId").is_some_and(|c| !c.is_empty());
        if !channel_ok || text.trim().is_empty() {
            return Err(OpenBotError::Refused(
                "Channel send needs a room and a non-empty message".into(),
            ));
        }
        query["write"] = json!(true);
    }
    if op == "send" {
        let text = arg_str(&query, "text").unwrap_or_default();
        // No per-agent allowlist: any agent on a pinned
        // host may be sent to; only a missing target or an empty
        // message is refused here.
        let agent_ok = arg_str(&query, "agentId").is_some_and(|a| !a.is_empty());
        if !agent_ok || text.trim().is_empty() {
            return Err(OpenBotError::Refused(
                "Send needs an agent and a non-empty message".into(),
            ));
        }
        query["write"] = json!(true);
    }
    Ok(query)
}

// ---- Send receipts / dedup store (phase 2) ----
//
// Receipt discipline: a send or operation write reserves its
// clientMessageId in SQLite BEFORE any I/O, bound to a digest of the
// exact query. A retry with the same id and inputs replays the stored
// receipt without touching the peer; the same id with different
// inputs is a conflict; a reservation with no receipt means the
// outcome is uncertain and the send is never automatically repeated.
// Only the digest and the (scrubbed) receipt are stored — never the
// message body, never the session token (the token is attached after
// the digest is computed, exactly as dispatch does).

/// Canonical JSON byte shape (sorted keys, default
/// separators `, ` / `: `, ASCII-only escaping), so the digest
/// is over a stable canonical form. Covers the
/// JSON shapes queries actually carry (strings, bools, null, integer
/// numbers, arrays, objects); float formatting follows serde_json.
pub fn python_json_dumps(value: &Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_python_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_python_string(key, out);
                out.push_str(": ");
                write_python_json(val, out);
            }
            out.push('}');
        }
    }
}

fn write_python_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
}

/// The reservation digest: sha256 hex of the canonical query (the
/// query serialised as above).
pub fn send_digest(query: &Value) -> String {
    crate::util::sha256_hex(&python_json_dumps(query))
}

/// Scrub an operation-write result to the
/// identifiers and accepted state that may be persisted. Anything
/// unexpected (not accepted, wrong operation/clientMessageId, target
/// mismatch, malformed or missing new identifier) is an error, which
/// the caller treats as an uncertain outcome.
pub fn scrub_receipt(query: &Value, result: &Value) -> Result<Value, OpenBotError> {
    let bad = |rule: &str| OpenBotError::Unavailable(format!("receipt: {rule}"));
    if result.get("accepted") != Some(&json!(true))
        || result.get("operation") != query.get("op")
        || result.get("clientMessageId") != query.get("clientMessageId")
    {
        return Err(bad("Unexpected operation receipt"));
    }
    let mut clean = json!({
        "operation": query.get("op").cloned().unwrap_or(Value::Null),
        "clientMessageId": query.get("clientMessageId").cloned().unwrap_or(Value::Null),
        "accepted": true,
    });
    for field in [
        "agentId",
        "channelId",
        "taskId",
        "workflowId",
        "routineId",
        "turnId",
        "deliveryId",
        "waitId",
        "runId",
        "stepId",
        "threadId",
    ] {
        if let Some(expected) = query.get(field)
            && !expected.is_null()
            && result.get(field) != Some(expected)
        {
            return Err(bad("Unexpected operation target"));
        }
        if let Some(value) = result.get(field)
            && !value.is_null()
        {
            let text = value
                .as_str()
                .filter(|s| !s.is_empty() && s.chars().count() <= 128)
                .ok_or_else(|| bad("Invalid identifier"))?;
            clean[field] = json!(text);
        }
    }
    for (op, field) in [
        ("create_agent", "agentId"),
        ("create_channel", "channelId"),
        ("create_routine", "routineId"),
        ("start_thread", "taskId"),
        ("start_workflow", "runId"),
    ] {
        if query.get("op").and_then(|v| v.as_str()) == Some(op) && clean.get(field).is_none() {
            return Err(bad("Missing new identifier"));
        }
    }
    Ok(clean)
}

/// Outcome of a reservation attempt (bridge's sends-table dance).
#[derive(Debug)]
pub enum ReserveOutcome {
    /// Newly reserved; the caller performs I/O and completes it.
    Fresh,
    /// A completed receipt exists; replay it, no I/O.
    Replay(Value),
    /// Same id, different digest: bound to a different send.
    Conflict,
    /// Reserved but never completed: outcome uncertain.
    Uncertain,
}

/// The module's SQLite store: send receipts plus the channel-events
/// feed tables, in one file (`receipts.sqlite` in the state dir),
/// a single shared database.
pub struct OpenBotStore {
    conn: std::sync::Mutex<rusqlite::Connection>,
}

impl OpenBotStore {
    pub fn open(path: &std::path::Path) -> Result<OpenBotStore, OpenBotError> {
        // Create the state dir like Db::open does for the main database:
        // a fresh deploy must not need an operator mkdir on the host
        // before the module can configure itself.
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                OpenBotError::NotConfigured(format!(
                    "openbot state dir {} unavailable: {e}",
                    parent.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = crate::db::open_connection(path).map_err(|e| {
            OpenBotError::NotConfigured(format!("openbot state store unavailable: {e}"))
        })?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sends(
               id TEXT PRIMARY KEY, digest TEXT, receipt TEXT);
             CREATE TABLE IF NOT EXISTS observed(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS heartbeats(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
               seen INTEGER, rooms INTEGER, active INTEGER);
             CREATE TABLE IF NOT EXISTS roster_probes(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
               seen INTEGER, agents INTEGER);
             CREATE TABLE IF NOT EXISTS room_state(
               host TEXT, room TEXT, signature TEXT NOT NULL,
               PRIMARY KEY(host, room));
             CREATE TABLE IF NOT EXISTS changes(
               id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT,
               fingerprint TEXT, room TEXT, name TEXT, revision INTEGER,
               active INTEGER, observed INTEGER, source TEXT, kind TEXT,
               last_at TEXT);",
        )
        .map_err(|e| OpenBotError::NotConfigured(format!("openbot state schema failed: {e}")))?;
        Ok(OpenBotStore {
            conn: std::sync::Mutex::new(conn),
        })
    }

    /// Reserve (id, digest) before I/O: INSERT OR
    /// IGNORE, then read back the existing row when not fresh.
    pub fn reserve(&self, key: &str, digest: &str) -> Result<ReserveOutcome, OpenBotError> {
        let conn = self.conn.lock().unwrap();
        let fresh = conn
            .execute(
                "INSERT OR IGNORE INTO sends VALUES (?1, ?2, NULL)",
                rusqlite::params![key, digest],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("receipt store failed: {e}")))?;
        if fresh == 1 {
            return Ok(ReserveOutcome::Fresh);
        }
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT digest, receipt FROM sends WHERE id=?1",
                rusqlite::params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match row {
            Some((previous, _)) if previous != digest => Ok(ReserveOutcome::Conflict),
            Some((_, Some(receipt))) => {
                let value = serde_json::from_str(&receipt).unwrap_or(Value::Null);
                Ok(ReserveOutcome::Replay(value))
            }
            _ => Ok(ReserveOutcome::Uncertain),
        }
    }

    /// Store the completed receipt for a reserved id.
    pub fn complete(&self, key: &str, receipt: &Value) -> Result<(), OpenBotError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sends SET receipt=?1 WHERE id=?2",
            rusqlite::params![receipt.to_string(), key],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("receipt store failed: {e}")))?;
        Ok(())
    }
}

/// One recorded channel change (channel_events `changes` row, in
/// the shape `read_channel_events` returns).
fn record_change(
    conn: &rusqlite::Connection,
    host: &str,
    fingerprint: &str,
    room: &Value,
    kind: &str,
    observed: i64,
    source: &str,
) -> Result<Value, OpenBotError> {
    let name: String = room
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let revision = room.get("revision").and_then(|v| v.as_i64()).unwrap_or(0);
    let active = room
        .get("activeTasks")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let last_at: String = room
        .get("lastAt")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let room_id = room.get("id").and_then(|v| v.as_str()).unwrap_or_default();
    conn.execute(
            "INSERT INTO changes(host,fingerprint,room,name,revision,active,observed,source,kind,last_at) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            rusqlite::params![
                host, fingerprint, room_id, name, revision, active, observed, source, kind,
                last_at
            ],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
    let id = conn.last_insert_rowid();
    Ok(json!({
        "eventId": id,
        "hostId": host,
        "channelId": room_id,
        "channelName": name,
        "revision": revision,
        "activeTasks": active,
        "observedAt": observed,
        "trigger": source,
        "kind": kind,
        "lastMessageAt": last_at,
    }))
}

/// How many change rows the durable feed retains (channel_events.KEEP).
pub const CHANNEL_FEED_KEEP: i64 = 10_000;

/// One page of channel-feed reads: (events, floor id, latest id).
pub type ChangesPage = (Vec<Value>, Option<i64>, Option<i64>);

impl OpenBotStore {
    /// Fold one peer snapshot
    /// (`{rooms: [...], trigger: "event"|"sync"}`) into the durable
    /// feed for a pinned host. The first snapshot under a fingerprint
    /// is a silent baseline (room_state reset, no changes); later
    /// signature changes append added/changed/archived records,
    /// except rooms still `streaming`, whose signature settles later.
    /// Returns the change records created (empty for a baseline), in
    /// the read shape — the values an MCP Events publisher
    /// delivers for `openbot.channel_changed`.
    pub fn record_snapshot(
        &self,
        host: &str,
        fingerprint: &str,
        packet: &Value,
        now: i64,
    ) -> Result<Vec<Value>, OpenBotError> {
        let invalid = |rule: &str| OpenBotError::Unavailable(format!("channel feed: {rule}"));
        let rooms = packet
            .get("rooms")
            .and_then(|v| v.as_array())
            .ok_or_else(|| invalid("Invalid snapshot"))?;
        let source = packet
            .get("trigger")
            .and_then(|v| v.as_str())
            .filter(|s| matches!(*s, "event" | "sync"))
            .ok_or_else(|| invalid("Invalid snapshot"))?;
        // Validate every room before mutating anything, so a bad
        // snapshot leaves the store untouched.
        for room in rooms {
            let id_ok = room
                .get("id")
                .and_then(|v| v.as_str())
                .is_some_and(is_valid_id);
            let sig_ok = room
                .get("signature")
                .and_then(|v| v.as_str())
                .is_some_and(is_valid_digest);
            if !id_ok || !sig_ok {
                return Err(invalid("Invalid channel"));
            }
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        let observed: Option<String> = tx
            .query_row(
                "SELECT fingerprint FROM observed WHERE host=?1",
                rusqlite::params![host],
                |r| r.get(0),
            )
            .ok();
        let fresh = observed.as_deref() != Some(fingerprint);
        if fresh {
            tx.execute(
                "DELETE FROM room_state WHERE host=?1",
                rusqlite::params![host],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
            tx.execute(
                "INSERT OR REPLACE INTO observed VALUES (?1, ?2)",
                rusqlite::params![host, fingerprint],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        }
        let mut changes = Vec::new();
        for room in rooms {
            let room_id = room.get("id").and_then(|v| v.as_str()).unwrap_or_default();
            let signature = room
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let previous: Option<String> = tx
                .query_row(
                    "SELECT signature FROM room_state WHERE host=?1 AND room=?2",
                    rusqlite::params![host, room_id],
                    |r| r.get(0),
                )
                .ok();
            if previous.as_deref() == Some(signature) {
                continue;
            }
            if room.get("status").and_then(|v| v.as_str()) == Some("streaming") {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO room_state VALUES (?1, ?2, ?3)",
                rusqlite::params![host, room_id, signature],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
            if !fresh {
                let archived = room
                    .get("archived")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let kind = if archived {
                    "archived"
                } else if previous.is_some() {
                    "changed"
                } else {
                    "added"
                };
                changes.push(record_change(
                    &tx,
                    host,
                    fingerprint,
                    room,
                    kind,
                    now,
                    source,
                )?);
            }
        }
        let active = rooms
            .iter()
            .filter(|r| !r.get("archived").and_then(|v| v.as_bool()).unwrap_or(false))
            .count() as i64;
        tx.execute(
            "INSERT OR REPLACE INTO heartbeats VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![host, fingerprint, now, rooms.len() as i64, active],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        tx.execute(
            "DELETE FROM changes WHERE id <= (SELECT MAX(id) FROM changes) - ?1",
            rusqlite::params![CHANNEL_FEED_KEEP],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        tx.commit()
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        Ok(changes)
    }

    /// Data half of a read: change rows after
    /// `after` for the pinned (host, fingerprint) pairs, plus the
    /// feed-wide floor/latest ids the gap computation needs. Fetches
    /// one row past the page so the caller can compute `more`.
    pub fn read_changes(
        &self,
        pins: &[(String, String)],
        after: i64,
        limit: i64,
    ) -> Result<ChangesPage, OpenBotError> {
        let conn = self.conn.lock().unwrap();
        let (floor, latest): (Option<i64>, Option<i64>) = conn
            .query_row("SELECT MIN(id), MAX(id) FROM changes", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        let mut events = Vec::new();
        if !pins.is_empty() {
            let where_clause = pins
                .iter()
                .map(|_| "(host=? AND fingerprint=?)")
                .collect::<Vec<_>>()
                .join(" OR ");
            let sql = format!(
                "SELECT id,host,room,name,revision,active,observed,source,kind,last_at \
                 FROM changes WHERE id>? AND ({where_clause}) ORDER BY id LIMIT ?"
            );
            let mut values: Vec<rusqlite::types::Value> =
                vec![rusqlite::types::Value::Integer(after)];
            for (host, fingerprint) in pins {
                values.push(rusqlite::types::Value::Text(host.clone()));
                values.push(rusqlite::types::Value::Text(fingerprint.clone()));
            }
            values.push(rusqlite::types::Value::Integer(limit + 1));
            let mut stmt = conn.prepare(&sql).map_err(|e| {
                OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
            })?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values.iter()), |r| {
                    Ok(json!({
                        "eventId": r.get::<_, i64>(0)?,
                        "hostId": r.get::<_, String>(1)?,
                        "channelId": r.get::<_, String>(2)?,
                        "channelName": r.get::<_, String>(3)?,
                        "revision": r.get::<_, i64>(4)?,
                        "activeTasks": r.get::<_, i64>(5)?,
                        "observedAt": r.get::<_, i64>(6)?,
                        "trigger": r.get::<_, String>(7)?,
                        "kind": r.get::<_, String>(8)?,
                        "lastMessageAt": r.get::<_, String>(9)?,
                    }))
                })
                .map_err(|e| {
                    OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
                })?;
            for row in rows {
                events.push(row.map_err(|e| {
                    OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
                })?);
            }
        }
        Ok((events, floor, latest))
    }
}

/// Read a private file: regular file, owner
/// only (mode & 0o077 == 0). Contents are trimmed. (The owner uid is not checked:
/// this server has no libc dependency, so mode + regular
/// file is the enforceable subset — the files live in operator-owned
/// directories.)
pub fn read_private_file(path: &std::path::Path) -> Result<String, OpenBotError> {
    let meta = std::fs::metadata(path).map_err(|_| {
        OpenBotError::NotConfigured("Expected a private, owner-only regular file".into())
    })?;
    if !meta.is_file() {
        return Err(OpenBotError::NotConfigured(
            "Expected a private, owner-only regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(OpenBotError::NotConfigured(
                "Expected a private, owner-only regular file".into(),
            ));
        }
    }
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|_| {
            OpenBotError::NotConfigured("Expected a private, owner-only regular file".into())
        })
}

/// Client id of a grant that applies to every caller.
pub const GRANT_ALL_CLIENTS: &str = "*";

const POLICY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS openbot_hosts(
  host_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
  required INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS openbot_grants(
  host_id TEXT NOT NULL, client_id TEXT NOT NULL, operations TEXT NOT NULL,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(host_id, client_id));
 CREATE TABLE IF NOT EXISTS openbot_grant_audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
  action TEXT NOT NULL, host_id TEXT NOT NULL, client_id TEXT,
  detail TEXT NOT NULL, at INTEGER NOT NULL);";

/// Create the OpenBot policy tables. The module owns them, so they are
/// created when the server starts rather than by a baseline migration.
pub fn ensure_policy_schema(db: &crate::db::Db) -> anyhow::Result<()> {
    db.conn().execute_batch(POLICY_SCHEMA)?;
    Ok(())
}

fn validate_host_entry(
    host_id: &str,
    fingerprint: &str,
    operations: &Value,
) -> Result<(), OcError> {
    let doc = json!({"hosts": {host_id: {"fingerprint": fingerprint, "operations": operations}}});
    Policy::from_json(&doc.to_string())
        .map(|_| ())
        .map_err(|e| OcError::Invalid(e.to_string()))
}

fn validate_client_id(client_id: &str) -> Result<(), OcError> {
    if client_id == GRANT_ALL_CLIENTS || is_valid_id(client_id) {
        Ok(())
    } else {
        Err(OcError::Invalid(
            "client_id must be '*' or a valid Id".into(),
        ))
    }
}

fn audit(
    conn: &rusqlite::Connection,
    actor: &str,
    action: &str,
    host_id: &str,
    client_id: Option<&str>,
    detail: &str,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO openbot_grant_audit(actor,action,host_id,client_id,detail,at) VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![actor, action, host_id, client_id, detail, now],
    )
    .map(|_| ())
}

/// Pin a host to a fingerprint (`Some`), or unpin it and drop its grants
/// (`None`). Every change is recorded in the audit table.
pub fn set_host(
    db: &crate::db::Db,
    actor: &str,
    host_id: &str,
    fingerprint: Option<&str>,
) -> Result<Value, OcError> {
    if !is_valid_id(host_id) {
        return Err(OcError::Invalid("host_id is not a valid Id".into()));
    }
    let now = crate::util::now_secs();
    let mut conn = db.conn();
    let tx = conn.transaction().map_err(unavailable)?;
    match fingerprint {
        Some(fp) => {
            validate_host_entry(host_id, fp, &json!({}))?;
            tx.execute(
                "INSERT INTO openbot_hosts(host_id,fingerprint,required,updated_by,updated_at) VALUES(?1,?2,1,?3,?4)
                 ON CONFLICT(host_id) DO UPDATE SET fingerprint=excluded.fingerprint,
                 updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                rusqlite::params![host_id, fp, actor, now],
            )
            .map_err(unavailable)?;
            audit(&tx, actor, "pin_host", host_id, None, fp, now).map_err(unavailable)?;
        }
        None => {
            tx.execute("DELETE FROM openbot_grants WHERE host_id=?1", [host_id])
                .map_err(unavailable)?;
            tx.execute("DELETE FROM openbot_hosts WHERE host_id=?1", [host_id])
                .map_err(unavailable)?;
            audit(&tx, actor, "unpin_host", host_id, None, "", now).map_err(unavailable)?;
        }
    }
    tx.commit().map_err(unavailable)?;
    Ok(json!({"hostId": host_id, "pinned": fingerprint.is_some()}))
}

/// Grant (`Some`, the operations document) or revoke (`None`) one client's
/// operations on a pinned host. `GRANT_ALL_CLIENTS` applies to every caller.
pub fn set_grant(
    db: &crate::db::Db,
    actor: &str,
    host_id: &str,
    client_id: &str,
    operations: Option<&Value>,
) -> Result<Value, OcError> {
    validate_client_id(client_id)?;
    let now = crate::util::now_secs();
    let mut conn = db.conn();
    let tx = conn.transaction().map_err(unavailable)?;
    let fingerprint: String = tx
        .query_row(
            "SELECT fingerprint FROM openbot_hosts WHERE host_id=?1",
            [host_id],
            |r| r.get(0),
        )
        .map_err(|_| OcError::NotFound("host is not pinned".into()))?;
    match operations {
        Some(ops) => {
            validate_host_entry(host_id, &fingerprint, ops)?;
            let text = ops.to_string();
            tx.execute(
                "INSERT INTO openbot_grants(host_id,client_id,operations,updated_by,updated_at) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(host_id,client_id) DO UPDATE SET operations=excluded.operations,
                 updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                rusqlite::params![host_id, client_id, text, actor, now],
            )
            .map_err(unavailable)?;
            audit(&tx, actor, "grant", host_id, Some(client_id), &text, now)
                .map_err(unavailable)?;
        }
        None => {
            tx.execute(
                "DELETE FROM openbot_grants WHERE host_id=?1 AND client_id=?2",
                rusqlite::params![host_id, client_id],
            )
            .map_err(unavailable)?;
            audit(&tx, actor, "revoke", host_id, Some(client_id), "", now).map_err(unavailable)?;
        }
    }
    tx.commit().map_err(unavailable)?;
    Ok(json!({"hostId": host_id, "clientId": client_id, "granted": operations.is_some()}))
}

/// Pinned hosts, grants and the most recent audit records.
pub fn list_policy(db: &crate::db::Db) -> Result<Value, OcError> {
    let conn = db.conn();
    let hosts = query_rows(
        &conn,
        "SELECT host_id,fingerprint,required,updated_by,updated_at FROM openbot_hosts ORDER BY host_id",
        |r| {
            Ok(
                json!({"hostId": r.get::<_, String>(0)?, "fingerprint": r.get::<_, String>(1)?,
                   "required": r.get::<_, i64>(2)? != 0, "updatedBy": r.get::<_, String>(3)?,
                   "updatedAt": r.get::<_, i64>(4)?}),
            )
        },
    )?;
    let grants = query_rows(
        &conn,
        "SELECT host_id,client_id,operations,updated_by,updated_at FROM openbot_grants ORDER BY host_id,client_id",
        |r| {
            let ops: String = r.get(2)?;
            Ok(
                json!({"hostId": r.get::<_, String>(0)?, "clientId": r.get::<_, String>(1)?,
                      "operations": serde_json::from_str::<Value>(&ops).unwrap_or(Value::Null),
                      "updatedBy": r.get::<_, String>(3)?, "updatedAt": r.get::<_, i64>(4)?}),
            )
        },
    )?;
    let audit_rows = query_rows(
        &conn,
        "SELECT seq,actor,action,host_id,client_id,detail,at FROM openbot_grant_audit ORDER BY seq DESC LIMIT 100",
        |r| {
            Ok(
                json!({"seq": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?,
                      "action": r.get::<_, String>(2)?, "hostId": r.get::<_, String>(3)?,
                      "clientId": r.get::<_, Option<String>>(4)?,
                      "detail": r.get::<_, String>(5)?, "at": r.get::<_, i64>(6)?}),
            )
        },
    )?;
    Ok(json!({"hosts": hosts, "grants": grants, "audit": audit_rows}))
}

fn query_rows(
    conn: &rusqlite::Connection,
    sql: &str,
    map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Value>,
) -> Result<Vec<Value>, OcError> {
    let mut stmt = conn.prepare(sql).map_err(unavailable)?;
    let rows = stmt.query_map([], |r| map(r)).map_err(unavailable)?;
    rows.collect::<Result<_, _>>().map_err(unavailable)
}

fn unavailable(e: impl std::fmt::Display) -> OcError {
    OcError::Unavailable(e.to_string())
}

/// The policy a caller sees: every pinned host, with the operations of
/// the `*` grants united with the caller's own grants when `client` is
/// given. Read from the database on every call.
pub fn load_db_policy(db: &crate::db::Db, client: Option<&str>) -> anyhow::Result<Policy> {
    let conn = db.conn();
    let mut policy = Policy::default();
    let mut stmt =
        conn.prepare("SELECT host_id,fingerprint,required FROM openbot_hosts ORDER BY host_id")?;
    let pins = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    for pin in pins {
        let (host_id, fingerprint, required) = pin?;
        policy.hosts.insert(
            host_id,
            HostPolicy {
                fingerprint,
                required: required != 0,
                operations: OperationsPolicy::default(),
                channel_send_to: Default::default(),
                send_to: Default::default(),
            },
        );
    }
    let mut stmt = conn.prepare(
        "SELECT host_id,operations FROM openbot_grants WHERE client_id=?1 OR client_id=?2",
    )?;
    let grants = stmt.query_map(rusqlite::params![GRANT_ALL_CLIENTS, client], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for grant in grants {
        let (host_id, operations) = grant?;
        let parsed: OperationsPolicy = serde_json::from_str(&operations)?;
        if let Some(host) = policy.hosts.get_mut(&host_id) {
            host.operations.merge(&parsed);
        }
    }
    Ok(policy)
}

/// One-time seed from the legacy policy file: its pins are inserted and each
/// host's operations become a `*` grant. Runs once per database through the
/// registry seed marker; the file is not read again after that.
pub fn seed_policy_from_file(
    db: &crate::db::Db,
    path: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let policy = match read_private_file(path).and_then(|text| Policy::from_json(&text)) {
        Ok(policy) => policy,
        Err(e) => {
            tracing::warn!(
                "openbot policy file not seeded ({}): {}",
                path.display(),
                e.kind()
            );
            return Ok(());
        }
    };
    db.seed_once(&crate::registry::STORE_OPENBOT_HOSTS, |conn, now| {
        let mut n = 0;
        for (host_id, host) in &policy.hosts {
            n += conn.execute(
                "INSERT OR IGNORE INTO openbot_hosts(host_id,fingerprint,required,updated_by,updated_at) VALUES(?1,?2,?3,'seed',?4)",
                rusqlite::params![host_id, host.fingerprint, host.required as i64, now],
            )?;
            let ops = serde_json::to_string(&host.operations)?;
            conn.execute(
                "INSERT OR IGNORE INTO openbot_grants(host_id,client_id,operations,updated_by,updated_at) VALUES(?1,'*',?2,'seed',?3)",
                rusqlite::params![host_id, ops, now],
            )?;
            audit(conn, "seed", "seed", host_id, Some(GRANT_ALL_CLIENTS), "", now)?;
        }
        Ok(n)
    })?;
    Ok(())
}

/// Write a private file: a
/// uniquely named sibling temp file (0600 on unix), value + "\n",
/// then an atomic rename over the target; the temp file is removed
/// on any failure. Used for the account device id and session token
/// — values are never logged or returned beyond the file itself.
pub fn write_private_file(path: &std::path::Path, value: &str) -> Result<(), OpenBotError> {
    let tmp = path.with_file_name(uuid_v4_string());
    let written = (|| -> Result<(), OpenBotError> {
        {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp).map_err(|e| {
                OpenBotError::Unavailable(format!("cannot create private file: {e}"))
            })?;
            use std::io::Write;
            file.write_all(value.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .map_err(|e| {
                    OpenBotError::Unavailable(format!("cannot write private file: {e}"))
                })?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| OpenBotError::Unavailable(format!("cannot replace private file: {e}")))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Canonical random UUID (also used for device ids).
pub fn uuid_v4_string() -> String {
    let mut bytes = [0u8; 16];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = crate::util::hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// A framed-call id: 32 lowercase hex chars (a
/// UUIDv4 without hyphens, which the peer's serve loop validates).
fn new_call_id() -> String {
    let mut bytes = [0u8; 16];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut bytes);
    crate::util::hex(&bytes)
}

/// Read the account session token through its credential_ref, with
/// the same private-file rules. Missing file → the sign-in refusal;
/// empty file → "No OpenBot session".
pub fn read_session_token(
    secrets_dir: &std::path::Path,
    credential_ref: &str,
) -> Result<String, OpenBotError> {
    crate::opencode::validate_credential_ref(credential_ref)
        .map_err(|e| OpenBotError::NotConfigured(e.to_string()))?;
    let token = read_private_file(&secrets_dir.join(credential_ref)).map_err(|_| {
        OpenBotError::NotConfigured(
            "Dedicated OpenBot sign-in required on the service host.".into(),
        )
    })?;
    if token.is_empty() {
        return Err(OpenBotError::NotConfigured("No OpenBot session".into()));
    }
    Ok(token)
}

/// Sink for durable channel changes produced by the watch jobs (and
/// the ingest API): the MCP Events publisher for
/// `openbot.channel_changed` when the knock module is present.
/// Publishing is best-effort — a delivery failure never kills the
/// feed (the durable store remains the source of truth, exactly as
/// `read_channel_events` is the durable read).
pub trait ChannelChangeSink: Send + Sync {
    fn publish<'a>(
        &'a self,
        host_id: &'a str,
        change: &'a Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
}

/// Fold one peer snapshot into the durable feed and refresh the
/// host's in-memory status (ChannelEvents.record + the status half
/// of the phase-2 ingest API). Shared by `ingest_snapshot` and the
/// watch stream so both paths produce identical feed state.
fn apply_snapshot(
    store: &OpenBotStore,
    status: &std::sync::Mutex<std::collections::HashMap<String, Value>>,
    host: &str,
    fingerprint: &str,
    packet: &Value,
    now: i64,
) -> Result<Vec<Value>, OpenBotError> {
    let changes = store.record_snapshot(host, fingerprint, packet, now)?;
    let rooms = packet.get("rooms").and_then(|v| v.as_array());
    let total = rooms.map(|r| r.len()).unwrap_or(0);
    let active = rooms
        .map(|rs| {
            rs.iter()
                .filter(|r| !r.get("archived").and_then(|v| v.as_bool()).unwrap_or(false))
                .count()
        })
        .unwrap_or(0);
    status.lock().unwrap().insert(
        host.to_string(),
        json!({
            "state": "connected",
            "lastSync": now,
            "channels": total,
            "activeChannels": active,
        }),
    );
    Ok(changes)
}

impl OpenBotStore {
    /// Roster probe success row (channel_events `_probe`):
    /// (host, fingerprint, seen, agents).
    pub fn set_roster_probe(
        &self,
        host: &str,
        fingerprint: &str,
        seen: i64,
        agents: i64,
    ) -> Result<(), OpenBotError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO roster_probes VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![host, fingerprint, seen, agents],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        Ok(())
    }

    /// Roster probe failure / stream teardown: the row is deleted
    /// (channel_events `_probe` exception path and `_stream` finally).
    pub fn clear_roster_probe(&self, host: &str) -> Result<(), OpenBotError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM roster_probes WHERE host=?1",
            rusqlite::params![host],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        Ok(())
    }

    /// Test/inspection read of the roster probe row:
    /// (fingerprint, seen, agents).
    pub fn roster_probe(&self, host: &str) -> Option<(String, i64, i64)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT fingerprint, seen, agents FROM roster_probes WHERE host=?1",
            rusqlite::params![host],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }
}

// ---- Persistent peer watch jobs (phase 4) ----
//
// Stream machinery: one
// long-lived framed peer process per pinned host. The peer's first
// stdin line is the watch request ({op:"watch", hostId, token,
// fingerprint}); it then emits snapshot lines ({trigger, rooms})
// and framed call replies ({replyTo, result|error}); the parent
// writes framed calls ({callId, command}) on the same stdin
// (native.mjs `serve`). Calls carry no token — the watch process
// already holds the session — and are validated against the pin,
// exactly like ChannelEvents.call. Reconnect/backoff, the roster
// probe and the status map follow the peer protocol; see WatchConfig for
// the numbers.

/// Watch timings: 110s line-read timeout,
/// 45s framed-call timeout, roster probe every ≥30s, reconnect
/// backoff 5s doubling from there. Two deliberate deviations
/// (round 3): the backoff cap is 30s, not 120s
/// watches can flap, and a dropped watch should
/// recover in seconds; callers are covered by the one-shot
/// fallback meanwhile, so a long watch backoff buys nothing. And
/// `ready_grace` is new: it bounds how long a
/// dispatch waits for the watch peer to become ready before
/// falling back to a one-shot peer call.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub read_timeout: Duration,
    pub call_timeout: Duration,
    pub probe_interval: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    /// Dispatch grace: how long a host-dependent call waits for
    /// the watch peer's readiness before the one-shot fallback.
    pub ready_grace: Duration,
}

impl Default for WatchConfig {
    fn default() -> Self {
        WatchConfig {
            read_timeout: Duration::from_secs(110),
            call_timeout: Duration::from_secs(45),
            probe_interval: Duration::from_secs(30),
            backoff_initial: Duration::from_secs(5),
            backoff_max: Duration::from_secs(30),
            ready_grace: Duration::from_secs(3),
        }
    }
}

/// Max framed line size (8 MiB).
const WATCH_MAX_LINE: usize = 8 * 2usize.pow(20);

/// One live watch connection: framed reader + writer halves and,
/// for a real peer process, the child to reap on teardown.
pub struct WatchSession {
    pub reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    pub writer: Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>,
    child: Option<tokio::process::Child>,
}

impl WatchSession {
    /// Teardown: dropping the writer
    /// closes the peer's stdin (its serve loop ends and it disposes
    /// the session itself), then wait briefly and kill if needed.
    /// SIGTERM is sent first; stdin EOF reaches the same
    /// peer shutdown path in native.mjs, and the kill is the same
    /// fallback.
    async fn terminate(&mut self) {
        self.writer = None;
        if let Some(mut child) = self.child.take() {
            match tokio::time::timeout(Duration::from_secs(6), child.wait()).await {
                Ok(_) => {}
                Err(_) => {
                    let _ = child.kill().await;
                }
            }
        }
    }
}

/// Opens one watch connection per attempt (the supervisor retries).
/// The production implementation spawns the Node peer; tests drive
/// in-process duplex streams or a mock peer process through the
/// same trait.
pub trait WatchConnector: Send + Sync {
    fn connect<'a>(
        &'a self,
        watch_line: &'a Value,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<WatchSession, OpenBotError>> + Send + 'a>,
    >;
}

/// Production connector: `node <peer binary>`, PATH-only
/// environment, stderr discarded — the same discipline as
/// NativePeerTransport. The watch request is
/// the first framed line; the session token travels only there,
/// never in argv or logs.
pub struct PeerWatchConnector {
    pub binary: PathBuf,
    endpoints: EndpointSource,
}

impl PeerWatchConnector {
    pub fn new(binary: PathBuf, endpoints: EndpointSource) -> Self {
        PeerWatchConnector { binary, endpoints }
    }
}

impl WatchConnector for PeerWatchConnector {
    fn connect<'a>(
        &'a self,
        watch_line: &'a Value,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<WatchSession, OpenBotError>> + Send + 'a>,
    > {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            let endpoints = (self.endpoints)()?;
            let mut child = peer_command(&self.binary, &endpoints)
                .spawn()
                .map_err(|e| OpenBotError::Unavailable(format!("cannot start peer: {e}")))?;
            let mut stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut line = serde_json::to_vec(watch_line).unwrap_or_default();
            line.push(b'\n');
            stdin
                .write_all(&line)
                .await
                .map_err(|e| OpenBotError::Unavailable(format!("peer write failed: {e}")))?;
            Ok(WatchSession {
                reader: Box::new(stdout),
                writer: Some(Box::new(stdin)),
                child: Some(child),
            })
        })
    }
}

/// Per-host watch state shared between the stream task (writer,
/// resolver) and framed callers.
/// The single pending framed call per host (ChannelEvents keeps
/// exactly one pending slot per host): call id + reply channel.
type PendingCall = Option<(
    String,
    tokio::sync::oneshot::Sender<Result<Value, OpenBotError>>,
)>;

struct WatchHostState {
    pin: String,
    writer: tokio::sync::Mutex<Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>>,
    pending: tokio::sync::Mutex<PendingCall>,
    ready: tokio::sync::watch::Sender<bool>,
    /// Keeps one receiver alive for the state's whole life: with
    /// zero receivers a tokio watch `send` fails and the value is
    /// not stored, which would silently freeze readiness at false.
    _ready_keepalive: tokio::sync::watch::Receiver<bool>,
    call_lock: tokio::sync::Mutex<()>,
}

impl WatchHostState {
    fn new(pin: String) -> std::sync::Arc<Self> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        std::sync::Arc::new(WatchHostState {
            pin,
            writer: tokio::sync::Mutex::new(None),
            pending: tokio::sync::Mutex::new(None),
            ready: tx,
            _ready_keepalive: rx,
            call_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn set_ready(&self, value: bool) {
        let _ = self.ready.send(value);
    }
}

/// Dependencies shared by every per-host watch loop.
#[derive(Clone)]
struct WatchDeps {
    policy: Policy,
    store: std::sync::Arc<OpenBotStore>,
    session: std::sync::Arc<dyn Fn() -> Result<String, OpenBotError> + Send + Sync>,
    connector: std::sync::Arc<dyn WatchConnector>,
    status: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Value>>>,
    sink: Option<std::sync::Arc<dyn ChannelChangeSink>>,
    config: WatchConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

fn disconnected() -> OpenBotError {
    OpenBotError::Unavailable("Disconnected".into())
}

fn set_watch_status(
    status: &std::sync::Mutex<std::collections::HashMap<String, Value>>,
    host: &str,
    value: Value,
) {
    status.lock().unwrap().insert(host.to_string(), value);
}

/// The supervisor: one reconnect loop per pinned host, started and
/// stopped by the server (module lifecycle): starting twice is a no-op, stopping
/// cancels every job and clears readiness.
#[derive(Default)]
pub struct WatchSupervisor {
    inner: std::sync::Mutex<Option<WatchRunning>>,
}

struct WatchRunning {
    hosts: std::collections::HashMap<String, std::sync::Arc<WatchHostState>>,
    config: WatchConfig,
    jobs: Vec<tokio::task::JoinHandle<()>>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl WatchSupervisor {
    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap().is_some()
    }

    /// Spawn one loop per pinned host. No-op when already running.
    fn start(&self, deps: WatchDeps) {
        let mut inner = self.inner.lock().unwrap();
        if inner.is_some() {
            return;
        }
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut deps = deps;
        deps.shutdown = shutdown_rx;
        let config = deps.config.clone();
        let mut hosts = std::collections::HashMap::new();
        let mut jobs = Vec::new();
        for (host, host_policy) in &deps.policy.hosts {
            let state = WatchHostState::new(host_policy.fingerprint.clone());
            hosts.insert(host.clone(), state.clone());
            let host_deps = deps.clone();
            let host_id = host.clone();
            jobs.push(tokio::spawn(async move {
                watch_host_loop(host_deps, state, host_id).await;
            }));
        }
        *inner = Some(WatchRunning {
            hosts,
            config,
            jobs,
            shutdown: shutdown_tx,
        });
    }

    /// Cancel every job and wait for
    /// the stream cleanups to finish.
    pub async fn stop(&self) {
        let running = self.inner.lock().unwrap().take();
        if let Some(running) = running {
            // Signal first so stream cleanups run (readiness
            // cleared, pending calls failed, peers terminated);
            // abort is only the backstop for a stuck loop.
            let _ = running.shutdown.send(true);
            let mut jobs = running.jobs;
            for job in &mut jobs {
                if tokio::time::timeout(Duration::from_secs(2), &mut *job)
                    .await
                    .is_err()
                {
                    job.abort();
                    let _ = job.await;
                }
            }
        }
    }

    /// Whether the host's watch peer is ready right now (its first
    /// snapshot has been recorded). False when not running or the
    /// host has no watch job.
    pub fn is_ready(&self, host: &str) -> bool {
        let inner = self.inner.lock().unwrap();
        inner
            .as_ref()
            .and_then(|running| running.hosts.get(host))
            .is_some_and(|state| *state.ready.borrow())
    }

    /// Wait up to `timeout` for the host's watch peer to become
    /// ready; true if it is ready by then. Returns promptly false
    /// when not running or the host has no watch job — the caller
    /// (module dispatch) then falls back to a one-shot peer call
    /// instead of burning the whole call budget in the framed
    /// call's readiness wait (round 3).
    pub async fn wait_ready(&self, host: &str, timeout: Duration) -> bool {
        let state = {
            let inner = self.inner.lock().unwrap();
            inner
                .as_ref()
                .and_then(|running| running.hosts.get(host).cloned())
        };
        let Some(state) = state else {
            return false;
        };
        if *state.ready.borrow() {
            return true;
        }
        let mut ready_rx = state.ready.subscribe();
        matches!(
            tokio::time::timeout(timeout, ready_rx.wait_for(|ready| *ready)).await,
            Ok(Ok(_))
        )
    }

    /// The running jobs' (ready_grace, call_timeout); the defaults
    /// when not running. Module dispatch bounds its readiness
    /// grace and its one-shot fallback by these.
    pub fn timings(&self) -> (Duration, Duration) {
        let inner = self.inner.lock().unwrap();
        match inner.as_ref() {
            Some(running) => (running.config.ready_grace, running.config.call_timeout),
            None => {
                let config = WatchConfig::default();
                (config.ready_grace, config.call_timeout)
            }
        }
    }

    /// One framed call: validate the
    /// peer context (pin match, no token key), wait for readiness,
    /// write one framed call, and resolve the matching replyTo —
    /// stray replies are ignored by the stream task, as the
    /// protocol requires. The whole call is bounded by 45s.
    pub async fn call(&self, host: &str, command: &Value) -> Result<Value, OpenBotError> {
        let (state, config) = {
            let inner = self.inner.lock().unwrap();
            let running = inner.as_ref().ok_or_else(disconnected)?;
            (
                running.hosts.get(host).cloned().ok_or_else(disconnected)?,
                running.config.clone(),
            )
        };
        watch_framed_call(&state, &config, command).await
    }
}

/// One framed call over a live watch connection
/// (ChannelEvents.call): context validation first (pin match, no
/// token key), per-host call lock, readiness wait, one pending
/// slot, matching replyTo resolution by the stream task, and
/// decoding the reply packet. Bounded
/// by the configured call timeout (default 45s).
async fn watch_framed_call(
    state: &WatchHostState,
    config: &WatchConfig,
    command: &Value,
) -> Result<Value, OpenBotError> {
    if command.get("fingerprint").and_then(|v| v.as_str()) != Some(state.pin.as_str())
        || command.get("token").is_some()
    {
        return Err(OpenBotError::Refused("Invalid peer context".into()));
    }
    let call = async {
        let _guard = state.call_lock.lock().await;
        let mut ready_rx = state.ready.subscribe();
        ready_rx
            .wait_for(|ready| *ready)
            .await
            .map_err(|_| disconnected())?;
        let key = new_call_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        *state.pending.lock().await = Some((key.clone(), tx));
        let outcome = async {
            use tokio::io::AsyncWriteExt;
            let mut writer_slot = state.writer.lock().await;
            let writer = writer_slot.as_mut().ok_or_else(disconnected)?;
            let mut line =
                serde_json::to_vec(&json!({"callId": key, "command": command})).unwrap_or_default();
            line.push(b'\n');
            writer.write_all(&line).await.map_err(|_| disconnected())?;
            writer.flush().await.map_err(|_| disconnected())?;
            drop(writer_slot);
            rx.await.map_err(|_| disconnected())?
        }
        .await;
        // Clear our pending slot if the stream task did not
        // resolve it (timeout / write failure paths).
        let mut slot = state.pending.lock().await;
        if slot.as_ref().is_some_and(|(k, _)| *k == key) {
            *slot = None;
        }
        outcome
    };
    let packet = match tokio::time::timeout(config.call_timeout, call).await {
        Ok(packet) => packet?,
        Err(_) => {
            // Distinguish the failure mode that motivated
            // this: the budget died in the readiness wait because the
            // watch peer never connected (no first snapshot). A call
            // that was written but unanswered is a different fault.
            if !*state.ready.borrow() {
                let host = command
                    .get("hostId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                tracing::warn!(
                    "openbot framed call for host {host} failed: watch peer not ready \
                     (no snapshot received) within {:?}",
                    config.call_timeout
                );
                return Err(OpenBotError::Unavailable(format!(
                    "openbot peer not ready for host {host}: watch not connected"
                )));
            }
            tracing::warn!(
                "openbot framed call timed out after {:?}",
                config.call_timeout
            );
            return Err(OpenBotError::Unavailable("peer call timed out".into()));
        }
    };
    decode_answer(&packet)
}

/// The check command's exit mapping: login_required → 2,
/// discovery_failed or any failed host → 1, otherwise 0.
pub fn check_exit_code(report: &Value) -> i32 {
    let account = report.get("account").and_then(|v| v.as_str());
    if account == Some("login_required") {
        return 2;
    }
    if account == Some("discovery_failed") {
        return 1;
    }
    let failed = report
        .get("failed")
        .and_then(|v| v.as_array())
        .is_some_and(|f| !f.is_empty());
    if failed {
        return 1;
    }
    0
}

/// The device file kept next to the session file (a state directory could keep
/// both in its state directory; here both live behind the secrets
/// directory, the session under its credential_ref).
pub const DEVICE_FILE_NAME: &str = "openbot-device";

/// Operator prompts for the login flow. Implemented by the CLI
/// with real terminal reads; tests inject scripted answers. The
/// code value is consumed immediately and never stored or logged.
pub trait LoginPrompt: Send {
    fn email(&mut self) -> Result<String, OpenBotError>;
    fn code(&mut self) -> Result<String, OpenBotError>;
}

/// Operator-only email-code sign-in on a
/// dedicated device. Starts the email challenge, verifies the code
/// the operator types, and writes the issued session token to the
/// session file with write_private discipline. The token is only
/// ever written to that private file — it is not returned, logged,
/// or placed in any error. Refusal shapes:
/// a response without a usable session token (not a string of
/// 1..=512 chars, or no user) is "Session was not issued";
/// transport/HTTP failures carry a generic account
/// message. The terminal requirement itself is enforced by the
/// CLI caller (`Login needs a terminal`).
pub async fn login(
    http: &reqwest::Client,
    account_base: &str,
    secrets_dir: &std::path::Path,
    session_credential_ref: &str,
    prompt: &mut dyn LoginPrompt,
) -> Result<(), OpenBotError> {
    let generic = || {
        OpenBotError::Unavailable(
            "Check account access, private file permissions and policy format.".into(),
        )
    };
    crate::opencode::validate_credential_ref(session_credential_ref).map_err(|_| generic())?;
    let device_path = secrets_dir.join(DEVICE_FILE_NAME);
    if !device_path.is_file() {
        write_private_file(&device_path, &uuid_v4_string()).map_err(|_| generic())?;
    }
    let email = prompt.email()?.trim().to_string();
    let start = http
        .post(format!("{account_base}/v1/auth/email/start"))
        .header("Idempotency-Key", uuid_v4_string())
        .json(&json!({"email": email}))
        .send()
        .await
        .map_err(|_| generic())?;
    let challenge: Value = start
        .error_for_status()
        .map_err(|_| generic())?
        .json()
        .await
        .map_err(|_| generic())?;
    let challenge_id = challenge
        .get("challengeId")
        .and_then(|v| v.as_str())
        .ok_or_else(generic)?;
    let code = prompt.code()?.trim().to_string();
    let device_id = read_private_file(&device_path).map_err(|_| generic())?;
    let verify = http
        .post(format!("{account_base}/v1/mobile-auth/email/verify"))
        .json(&json!({
            "challengeId": challenge_id,
            "code": code,
            "deviceId": device_id,
            "deviceName": "Stoa",
            "platform": "unknown",
        }))
        .send()
        .await
        .map_err(|_| generic())?;
    let response: Value = verify
        .error_for_status()
        .map_err(|_| generic())?
        .json()
        .await
        .map_err(|_| generic())?;
    let token = response.get("sessionToken").and_then(|v| v.as_str());
    let user_ok = response
        .get("user")
        .is_some_and(|u| !u.is_null() && u.as_bool() != Some(false));
    let Some(token) = token.filter(|t| !t.is_empty() && t.len() <= 512) else {
        return Err(OpenBotError::Refused("Session was not issued".into()));
    };
    if !user_ok {
        return Err(OpenBotError::Refused("Session was not issued".into()));
    }
    write_private_file(&secrets_dir.join(session_credential_ref), token).map_err(|_| generic())?;
    Ok(())
}

/// One backoff step after a watch stream ends: returns
/// (delay to sleep before the next attempt, level carried into
/// the next failure). A stream that connected — it recorded at
/// least one snapshot — resets both to the initial delay, so a
/// flapping host retries promptly; consecutive failures double
/// the level toward the cap. Pure, so the sequence is pinned by
/// unit tests (round 3: the pre-fix loop decided the
/// reset from the status map and doubled unconditionally after
/// every sleep, so a host that connected and dropped still
/// climbed toward the 120s cap).
fn backoff_step(
    level: Duration,
    was_connected: bool,
    config: &WatchConfig,
) -> (Duration, Duration) {
    if was_connected {
        (config.backoff_initial, config.backoff_initial)
    } else {
        (
            level,
            std::cmp::min(config.backoff_max, level.saturating_mul(2)),
        )
    }
}

/// One host's reconnect loop (channel_events `_loop`): connecting →
/// connected (set by record) → retrying with backoff; the delay
/// resets to the initial value whenever the stream connected, and
/// the chosen delay is logged every cycle (a silent backoff is
/// what made a flapping watch look simply dead).
async fn watch_host_loop(deps: WatchDeps, state: std::sync::Arc<WatchHostState>, host: String) {
    let config = deps.config.clone();
    set_watch_status(&deps.status, &host, json!({"state": "connecting"}));
    let mut delay = config.backoff_initial;
    let mut shutdown = deps.shutdown.clone();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let was_connected = watch_run_stream(&deps, &state, &host).await;
        if *shutdown.borrow() {
            break;
        }
        let (sleep_for, next_delay) = backoff_step(delay, was_connected, &config);
        delay = next_delay;
        let prev = deps
            .status
            .lock()
            .unwrap()
            .get(&host)
            .cloned()
            .unwrap_or_else(|| json!({"state": "connecting"}));
        let mut next = prev.as_object().cloned().unwrap_or_default();
        next.insert("state".into(), json!("retrying"));
        next.insert("retrySeconds".into(), json!(sleep_for.as_secs()));
        set_watch_status(&deps.status, &host, Value::Object(next));
        tracing::info!(
            "openbot watch for host {host} reconnecting in {sleep_for:?} \
             (previous stream connected={was_connected})"
        );
        tokio::select! {
            _ = tokio::time::sleep(sleep_for) => {},
            _ = shutdown.changed() => break,
        }
    }
}

/// How the watch stream loop treats one parsed peer line. The
/// peer's stdout carries exactly three shapes (native.mjs): framed
/// replies (`{replyTo, ...}`), observer snapshots
/// (`{trigger, rooms}`), and — once, as the process exits —
/// main()'s terminal line: `{error: ...}` on failure (a refusal
/// name or "remote_failed") or `{stopped: true}` on a clean stop,
/// written WITHOUT a trailing newline. The terminal line is the
/// peer reporting its own death; it is not a snapshot and must
/// never reach `record_snapshot`. (A naive reader would pass
/// it to `record()` like any other line, whose 'Invalid snapshot'
/// raise is then swallowed by `_loop`'s retry — the same net
/// effect as ending the stream here, minus the misleading name.
/// Previously, every watch death surfaced as
/// "snapshot rejected: ... Invalid snapshot" because the terminal
/// line has neither `rooms` nor a valid `trigger`.)
#[derive(Debug, PartialEq)]
enum WatchLine {
    /// Framed call reply: resolve the pending call named by the id.
    Reply(String),
    /// An observer snapshot (carries `rooms`): fold it into the
    /// feed. Malformed snapshots (bad `trigger`, bad room) still
    /// route here so `record_snapshot`'s validation names them.
    Snapshot,
    /// main()'s terminal failure line: the peer is exiting with
    /// this error (a refusal name or "remote_failed").
    TerminalError(String),
    /// main()'s terminal clean-stop line (`{stopped: true}`).
    TerminalStopped,
    /// Anything else: not a shape the peer emits.
    Unexpected,
}

fn classify_watch_line(packet: &Value) -> WatchLine {
    if let Some(reply_to) = packet.get("replyTo").and_then(|v| v.as_str()) {
        return WatchLine::Reply(reply_to.to_string());
    }
    if packet.get("rooms").is_some() {
        return WatchLine::Snapshot;
    }
    if let Some(error) = packet.get("error").and_then(|v| v.as_str()) {
        return WatchLine::TerminalError(error.to_string());
    }
    if packet.get("stopped").and_then(|v| v.as_bool()) == Some(true) {
        return WatchLine::TerminalStopped;
    }
    WatchLine::Unexpected
}

/// One connection attempt (channel_events `_stream`): open the
/// watch, fold snapshot lines into the feed, resolve framed
/// replies, run the roster probe on its cadence. Returns
/// whether the stream ever connected (a snapshot was recorded).
/// Every exit path runs the cleanup: readiness cleared,
/// writer dropped, pending call failed with Disconnected, probe
/// cancelled, roster row deleted, peer terminated.
async fn watch_run_stream(
    deps: &WatchDeps,
    state: &std::sync::Arc<WatchHostState>,
    host: &str,
) -> bool {
    let config = &deps.config;
    let token = match (deps.session)() {
        Ok(token) => token,
        Err(e) => {
            tracing::warn!("openbot watch for host {host} cannot start: session read failed: {e}");
            return false;
        }
    };
    let watch_line = json!({
        "op": "watch", "hostId": host, "token": token, "fingerprint": state.pin,
    });
    let mut session = match deps.connector.connect(&watch_line).await {
        Ok(session) => session,
        Err(e) => {
            tracing::warn!("openbot watch for host {host} cannot start: peer connect failed: {e}");
            return false;
        }
    };
    let mut reader = tokio::io::BufReader::new(&mut session.reader);
    let mut connected = false;
    let mut probe: Option<tokio::task::JoinHandle<()>> = None;
    let mut probe_checked: Option<std::time::Instant> = None;
    let mut shutdown = deps.shutdown.clone();
    'read: loop {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read = tokio::select! {
            r = tokio::time::timeout(config.read_timeout, reader.read_line(&mut line)) => r,
            _ = shutdown.changed() => break 'read,
        };
        let size = match read {
            Ok(Ok(size)) => size,
            Ok(Err(e)) => {
                tracing::warn!("openbot watch stream for host {host} ended: read failed: {e}");
                break 'read;
            }
            Err(_) => {
                tracing::warn!(
                    "openbot watch stream for host {host} ended: no line within {:?} (connected={connected})",
                    config.read_timeout
                );
                break 'read;
            }
        };
        if size == 0 || line.len() > WATCH_MAX_LINE {
            tracing::warn!(
                "openbot watch stream for host {host} ended: {} (connected={connected})",
                if size == 0 {
                    "peer closed the stream"
                } else {
                    "oversized line"
                }
            );
            break 'read;
        }
        let packet: Value = match serde_json::from_str(line.trim_end()) {
            Ok(packet) => packet,
            Err(_) => {
                tracing::warn!("openbot watch stream for host {host} ended: unparseable line");
                break 'read;
            }
        };
        match classify_watch_line(&packet) {
            WatchLine::Reply(reply_to) => {
                let mut slot = state.pending.lock().await;
                let matches = slot.as_ref().is_some_and(|(key, _)| *key == reply_to);
                if matches {
                    let (_, tx) = slot.take().expect("pending checked");
                    let _ = tx.send(Ok(packet));
                }
                continue;
            }
            WatchLine::Snapshot => {}
            WatchLine::TerminalError(error) => {
                // The peer reporting its own death (a refusal name
                // or "remote_failed"), not a snapshot: the stream
                // ends here and the supervisor retries, as
                // a failed read does: the supervisor retries.
                //
                tracing::warn!(
                    "openbot watch stream for host {host} ended: peer exited with error: \
                     {error} (connected={connected})"
                );
                break 'read;
            }
            WatchLine::TerminalStopped => {
                tracing::info!(
                    "openbot watch stream for host {host} ended: peer stopped \
                     (connected={connected})"
                );
                break 'read;
            }
            WatchLine::Unexpected => {
                // Shape only: the line's top-level keys are all the
                // diagnosis needs and all that is safe to print for
                // an arbitrary line.
                let mut keys: Vec<&str> = packet
                    .as_object()
                    .map(|o| o.keys().map(String::as_str).collect())
                    .unwrap_or_default();
                keys.sort_unstable();
                tracing::warn!(
                    "openbot watch stream for host {host} ended: unexpected peer line \
                     (keys: {}) (connected={connected})",
                    keys.join(", ")
                );
                break 'read;
            }
        }
        let now = crate::util::now_secs();
        let changes =
            match apply_snapshot(&deps.store, &deps.status, host, &state.pin, &packet, now) {
                Ok(changes) => changes,
                Err(e) => {
                    tracing::warn!(
                        "openbot watch stream for host {host} ended: snapshot rejected: {e}"
                    );
                    break 'read;
                }
            };
        if !connected {
            // The pipe and readiness are published only
            // after the first recorded snapshot.
            *state.writer.lock().await = session.writer.take();
            state.set_ready(true);
            connected = true;
            tracing::info!("openbot watch connected for host {host} (first snapshot recorded)");
        }
        if let Some(sink) = &deps.sink {
            for change in &changes {
                sink.publish(host, change).await;
            }
        }
        // Roster probe (channel_events `_probe`): after a snapshot,
        // when the previous probe finished and the interval has
        // elapsed, exercise the same framed call path with `agents`.
        let probe_done = probe.as_ref().is_none_or(|handle| handle.is_finished());
        let due = probe_checked.is_none_or(|checked| checked.elapsed() >= config.probe_interval);
        if probe_done && due {
            probe_checked = Some(std::time::Instant::now());
            let probe_state = state.clone();
            let probe_store = deps.store.clone();
            let probe_host = host.to_string();
            let probe_pin = state.pin.clone();
            let probe_config = config.clone();
            probe = Some(tokio::spawn(async move {
                let command = json!({
                    "op": "agents", "hostId": probe_host, "fingerprint": probe_pin,
                });
                match watch_framed_call(&probe_state, &probe_config, &command).await {
                    Ok(result) => {
                        let agents = result
                            .get("agents")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len() as i64)
                            .unwrap_or(0);
                        let _ = probe_store.set_roster_probe(
                            &probe_host,
                            &probe_pin,
                            crate::util::now_secs(),
                            agents,
                        );
                    }
                    Err(_) => {
                        let _ = probe_store.clear_roster_probe(&probe_host);
                    }
                }
            }));
        }
    }
    // Final cleanup.
    state.set_ready(false);
    *state.writer.lock().await = None;
    if let Some((_, tx)) = state.pending.lock().await.take() {
        let _ = tx.send(Err(disconnected()));
    }
    if let Some(handle) = probe.take() {
        handle.abort();
    }
    let _ = deps.store.clear_roster_probe(host);
    session.terminate().await;
    connected
}

impl HostTransport for NativePeerTransport {
    fn call<'a>(
        &'a self,
        query: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>>
    {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            let endpoints = (self.endpoints)()?;
            let mut child = peer_command(&self.binary, &endpoints)
                .spawn()
                .map_err(|e| OpenBotError::Unavailable(format!("cannot start peer: {e}")))?;
            let mut stdin = child.stdin.take().expect("piped stdin");
            let payload = serde_json::to_vec(&query).unwrap_or_default();
            let write = async move {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.shutdown().await;
            };
            let out = tokio::time::timeout(self.timeout, async {
                let (_, out) = tokio::join!(write, child.wait_with_output());
                out
            })
            .await
            .map_err(|_| OpenBotError::Unavailable("peer timed out".into()))?
            .map_err(|e| OpenBotError::Unavailable(format!("peer failed: {e}")))?;
            let answer: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
                OpenBotError::Unavailable(
                    "Adapter unavailable. Check its build and native dependencies.".into(),
                )
            })?;
            if !out.status.success() && answer.get("result").is_none() {
                // A nonzero exit without a result is an adapter
                // failure, not a host refusal.
                if answer.get("error").is_none() {
                    return Err(OpenBotError::Unavailable(
                        "Adapter unavailable. Check its build and native dependencies.".into(),
                    ));
                }
            }
            decode_answer(&answer)
        })
    }
}

/// State held by AppState when the feature is on. `transport` is None until
/// a peer binary is configured and `policy` is None until a policy file is
/// configured; pinned tools then answer `not_configured` instead of
/// pretending to work. The session token is read per call from the private
/// credential file.
pub struct OpenBotModule {
    pub transport: Option<std::sync::Arc<dyn HostTransport>>,
    pub session_credential_ref: Option<String>,
    pub secrets_dir: Option<PathBuf>,
    pub policy: Option<Policy>,
    /// Peer binary path, retained alongside the one-shot transport
    /// so the watch supervisor can spawn long-lived framed peers
    /// (phase 4). None when no peer is configured.
    pub peer_binary: Option<PathBuf>,
    /// Where the account API and signal endpoints come from; None only in
    /// tests that drive the module with a mock transport.
    pub endpoints: Option<EndpointSource>,
    /// The server's policy source: the database (pins and grants, read on
    /// every call). None only in tests, which set `policy` directly.
    pub policy_db: Option<std::sync::Arc<crate::db::Db>>,
    /// Receipts + channel-feed store (state dir); None until
    /// STOA_OPENBOT_STATE_DIR is configured and opens.
    pub store: Option<std::sync::Arc<OpenBotStore>>,
    /// Per-host channel-feed status (channel_events `status` map):
    /// in-memory only.
    pub event_status: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Value>>>,
    /// Persistent peer watch jobs (phase 4); not running until
    /// `start_watch` is called by the server lifecycle.
    pub watch: WatchSupervisor,
    /// Publisher for durable channel changes (MCP Events
    /// `openbot.channel_changed`) when the knock module is present.
    pub change_sink: Option<std::sync::Arc<dyn ChannelChangeSink>>,
}

impl OpenBotModule {
    /// The policy as seen now for `client` (its grants plus the `*` grants;
    /// `None` means only `*`). Fail closed: None when the database cannot
    /// be read.
    pub fn current_policy(&self, client: Option<&str>) -> Option<Policy> {
        match &self.policy_db {
            Some(db) => match load_db_policy(db, client) {
                Ok(policy) => Some(policy),
                Err(e) => {
                    tracing::warn!("openbot policy not loaded from the database: {e}");
                    None
                }
            },
            None => self.policy.clone(),
        }
    }

    pub fn catalog(&self) -> Value {
        json!({
            "core_tools": CORE_TOOLS,
            "operations_tools": OPERATIONS_TOOLS,
            "implemented": [
                "openbot.list_hosts", "openbot.list_agents", "openbot.list_threads",
                "openbot.read_messages", "openbot.list_channels", "openbot.read_channel",
                "openbot.list_channel_tasks", "openbot.read_channel_events",
                "openbot.send_message", "openbot.send_channel_message",
                "openbot.operations (all grant-gated operations tools, phase 3)",
            ],
            "transport_configured": self.transport.is_some(),
            "endpoints_configured": self.endpoints.as_ref().is_some_and(|e| e().is_ok()),
            "policy_configured": self.current_policy(None).is_some(),
            "store_configured": self.store.is_some(),
            "note": "Phases 1-4: policy engine, core read tools, \
                     send receipts/dedup, the channel-events feed, all \
                     grant-gated operations tools, the persistent peer watch \
                     jobs (dispatch routes through them when ready, with a \
                     one-shot peer fallback when a watch peer is down) and \
                     the account session surface (check_service, operator login) \
                     are implemented; channel changes also publish as the \
                     openbot.channel_changed MCP Events type. Operations tools \
                     are listed only when a pinned host's policy makes them \
                     visible. Remaining: the phase-5 end-to-end comparison \
                     against a live peer setup. Listing hosts does not establish connectivity.",
        })
    }

    /// Pinned host ids from the loaded policy (the selectable values
    /// for ServerFilter event types at the MCP Events boundary).
    pub fn pinned_host_ids(&self) -> Vec<String> {
        self.current_policy(None)
            .map(|policy| policy.hosts.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn store(&self) -> Result<&std::sync::Arc<OpenBotStore>, OpenBotError> {
        self.store.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot state store not configured (STOA_OPENBOT_STATE_DIR)".into(),
            )
        })
    }

    fn session_token(&self) -> Result<String, OpenBotError> {
        let reference = self.session_credential_ref.as_deref().ok_or_else(|| {
            OpenBotError::NotConfigured("STOA_OPENBOT_SESSION_CREDENTIAL_REF not set".into())
        })?;
        let dir = self
            .secrets_dir
            .as_ref()
            .ok_or_else(|| OpenBotError::NotConfigured("no secrets directory configured".into()))?;
        read_session_token(dir, reference)
    }

    /// Session file path when both halves of the credential_ref
    /// configuration are present (check_service's existence probe,
    /// the watch start gate).
    fn session_file_path(&self) -> Option<PathBuf> {
        match (&self.secrets_dir, &self.session_credential_ref) {
            (Some(dir), Some(reference)) => Some(dir.join(reference)),
            _ => None,
        }
    }

    /// Start the persistent peer watch jobs, at
    /// server start: only when the module is configured
    /// (peer binary + policy + store) AND a session file exists.
    /// The loops own themselves from here; `stop_watch` is called
    /// at server shutdown. Starting is a no-op when
    /// already running or when there is no Tokio runtime to spawn
    /// into (unit-test construction outside a runtime).
    pub fn start_watch(&self) {
        // Every gate outcome is logged: the pre-fix build returned
        // silently on each of these, which made a dark watch
        // invisible in the logs.
        if let Some(endpoints) = &self.endpoints
            && let Err(e) = endpoints()
        {
            tracing::warn!("openbot watch not started: {e}");
            return;
        }
        let Some(endpoints) = self.endpoints.clone() else {
            tracing::info!("openbot watch not started: no endpoint source");
            return;
        };
        let policy_now = self.current_policy(None);
        let (Some(binary), Some(policy), Some(store)) = (
            self.peer_binary.clone(),
            policy_now.clone(),
            self.store.clone(),
        ) else {
            tracing::info!(
                "openbot watch not started: peer_binary={} policy={} store={}",
                self.peer_binary.is_some(),
                policy_now.is_some(),
                self.store.is_some()
            );
            return;
        };
        match self.session_file_path() {
            Some(path) if path.is_file() => {}
            other => {
                tracing::warn!(
                    "openbot watch not started: session file missing ({})",
                    other
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "no credential_ref configured".into())
                );
                return;
            }
        }
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::warn!("openbot watch not started: no Tokio runtime in scope");
            return;
        }
        let secrets_dir = self.secrets_dir.clone();
        let credential_ref = self.session_credential_ref.clone();
        let session: std::sync::Arc<dyn Fn() -> Result<String, OpenBotError> + Send + Sync> =
            std::sync::Arc::new(move || {
                let (Some(dir), Some(reference)) = (&secrets_dir, &credential_ref) else {
                    return Err(OpenBotError::NotConfigured(
                        "openbot session not configured".into(),
                    ));
                };
                read_session_token(dir, reference)
            });
        tracing::info!(
            "openbot watch starting for {} pinned host(s)",
            policy.hosts.len()
        );
        let (_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.watch.start(WatchDeps {
            policy,
            store,
            session,
            connector: std::sync::Arc::new(PeerWatchConnector::new(binary, endpoints)),
            status: self.event_status.clone(),
            sink: self.change_sink.clone(),
            config: WatchConfig::default(),
            shutdown: shutdown_rx,
        });
    }

    /// Start watch jobs with explicit dependencies (tests: mock
    /// connectors, fast timings). Same gating as `start_watch`
    /// minus configuration/session-file checks.
    pub fn start_watch_with(
        &self,
        connector: std::sync::Arc<dyn WatchConnector>,
        session: std::sync::Arc<dyn Fn() -> Result<String, OpenBotError> + Send + Sync>,
        config: WatchConfig,
    ) {
        let (Some(policy), Some(store)) = (self.current_policy(None), self.store.clone()) else {
            return;
        };
        let (_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.watch.start(WatchDeps {
            policy,
            store,
            session,
            connector,
            status: self.event_status.clone(),
            sink: self.change_sink.clone(),
            config,
            shutdown: shutdown_rx,
        });
    }

    /// Stop the watch jobs (server shutdown).
    pub async fn stop_watch(&self) {
        self.watch.stop().await;
    }

    /// Account/host half of the service check: session
    /// presence, host discovery, and per-host fingerprint
    /// re-verification with agent counts, in the report
    /// shape. An anonymous-401 + MCP handshake probe is not
    /// implemented: this server's anonymous rejection is its OAuth
    /// facade + the binary's healthcheck — so the report carries the
    /// module's identity and core tool set instead. The account states
    /// (`login_required`, `discovery_failed`, `connected`), the
    /// verified/failed/optional_unavailable split and the exit-code
    /// mapping (`check_exit_code`) are as documented. The check
    /// verifies against the current database-backed policy.
    pub async fn check_service(&self) -> Result<Value, OpenBotError> {
        let mut tools: Vec<&str> = CORE_TOOLS.to_vec();
        tools.sort_unstable();
        let mut report = json!({
            "mcp": "OpenBot",
            "tools": tools,
        });
        if let Some(endpoints) = &self.endpoints {
            endpoints()?;
        }
        // Presence only; content problems surface at discovery.
        let session_present = self.session_file_path().is_some_and(|path| path.is_file());
        if !session_present {
            report["account"] = json!("login_required");
            return Ok(report);
        }
        let discovered = match self.list_hosts().await {
            Ok(value) => value,
            Err(_) => {
                report["account"] = json!("discovery_failed");
                return Ok(report);
            }
        };
        let known: Vec<Value> = discovered
            .get("hosts")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        report["account"] = json!("connected");
        report["enrolled"] = json!(known.len());
        report["verified"] = json!([]);
        report["failed"] = json!([]);
        report["optional_unavailable"] = json!([]);
        // Policy for verification: the database-backed policy as it is
        // now (no startup snapshot).
        let policy = self.current_policy(None);
        if let Some(policy) = policy {
            let fingerprints: std::collections::HashMap<&str, &str> = known
                .iter()
                .filter_map(|h| Some((h.get("hostId")?.as_str()?, h.get("fingerprint")?.as_str()?)))
                .collect();
            for (host_id, host) in &policy.hosts {
                // Optional means an unreachable machine is
                // acceptable. A different identity at a previously
                // pinned ID always fails the check.
                if let Some(found) = fingerprints.get(host_id.as_str())
                    && *found != host.fingerprint
                {
                    report["failed"]
                        .as_array_mut()
                        .expect("array")
                        .push(json!(host_id));
                    continue;
                }
                match self.list_agents(host_id).await {
                    Ok(result) => {
                        let agents = result
                            .get("agents")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        report["verified"]
                            .as_array_mut()
                            .expect("array")
                            .push(json!({"host": host_id, "agents": agents}));
                    }
                    Err(_) => {
                        let key = if host.required {
                            "failed"
                        } else {
                            "optional_unavailable"
                        };
                        report[key]
                            .as_array_mut()
                            .expect("array")
                            .push(json!(host_id));
                    }
                }
            }
        }
        Ok(report)
    }

    fn transport(&self) -> Result<&std::sync::Arc<dyn HostTransport>, OpenBotError> {
        self.transport
            .as_ref()
            .ok_or_else(|| OpenBotError::NotConfigured("STOA_OPENBOT_PEER_BINARY not set".into()))
    }

    /// `hosts` op: account-level discovery, no pin required .
    pub async fn list_hosts(&self) -> Result<Value, OpenBotError> {
        let token = self.session_token()?;
        self.transport()?
            .call(json!({"op": "hosts", "token": token}))
            .await
    }

    /// Resilient dispatch (round 3): route one
    /// prepared host call. When the watch jobs are running and the
    /// host's peer is ready, the framed call carries no token — the
    /// watch process already holds the session. When the watch
    /// peer is NOT ready after a short grace, fall back to the
    /// one-shot transport with the token attached, bounded by the
    /// remainder of the framed call's budget: watches
    /// flap (peer connections drop and reconnects fail for tens of
    /// seconds at a time) while a standalone peer connects in ~1s,
    /// so waiting out the budget in the readiness wait
    /// would turn
    /// every flap into a 45s timeout. The fallback is invisible in
    /// result shape, and it can only trigger before any framed
    /// command is written (readiness precedes the write in
    /// `watch_framed_call`), so a receipted send is never executed
    /// twice by construction. When no watch jobs are running, the
    /// one-shot transport is called directly.
    async fn dispatch(
        &self,
        host_id: Option<&str>,
        query: &Value,
        token: &str,
    ) -> Result<Value, OpenBotError> {
        if self.watch.is_running() {
            let host = host_id.unwrap_or_default();
            let (grace, budget) = self.watch.timings();
            let started = tokio::time::Instant::now();
            if self.watch.wait_ready(host, grace).await {
                return self.watch.call(host, query).await;
            }
            let remaining = budget.saturating_sub(started.elapsed());
            tracing::warn!(
                "openbot dispatch for host {host}: watch peer not ready after \
                 {grace:?} grace; falling back to one-shot peer"
            );
            let mut query = query.clone();
            query["token"] = json!(token);
            let transport = self.transport()?;
            return match tokio::time::timeout(remaining, transport.call(query)).await {
                Ok(result) => result,
                Err(_) => Err(OpenBotError::Unavailable("peer call timed out".into())),
            };
        }
        let mut query = query.clone();
        query["token"] = json!(token);
        self.transport()?.call(query).await
    }

    /// One core op: policy gate first (no I/O on a
    /// refusal), then dispatch. Calls route through the
    /// persistent channel-events peer jobs when they are running
    /// (phase 4): the framed call carries no
    /// token — the watch process already holds the session. When no
    /// watch jobs are running, the session token is attached and the
    /// one-shot transport is called then. The
    /// session is read before dispatch either way (the session file is read
    /// first), so a missing session refuses even a
    /// watch-routed call.
    pub async fn run_core(
        &self,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        self.run_core_as(None, op, host_id, args).await
    }

    /// `run_core` for a named caller: operation tools are gated by that
    /// client's grants (plus the `*` grants).
    async fn run_core_as(
        &self,
        client: Option<&str>,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        if op == "hosts" {
            return self.list_hosts().await;
        }
        let policy = self.policy_or_err(client)?;
        let query = prepare_query(&policy, op, host_id, args)?;
        let token = self.session_token()?;
        self.dispatch(host_id, &query, &token).await
    }

    fn policy_or_err(&self, client: Option<&str>) -> Result<Policy, OpenBotError> {
        self.current_policy(client).ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot policy not available (the policy database could not be read)".into(),
            )
        })
    }

    /// A receipted op (core sends now;
    /// operation writes reuse this when their tools land): policy
    /// gate, session, then the reservation-before-I/O dance from the
    /// store. Policy is evaluated before every call, including
    /// receipt replays (a stated invariant).
    pub async fn run_receipted(
        &self,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        self.run_receipted_as(None, op, host_id, args).await
    }

    async fn run_receipted_as(
        &self,
        client: Option<&str>,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        let policy = self.policy_or_err(client)?;
        let query = prepare_query(&policy, op, host_id, args)?;
        let key = query
            .get("clientMessageId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| OpenBotError::Refused("Supply a canonical request UUID".into()))?;
        let write = is_write_op(op);
        // The two uncertain messages: writes get
        // "Outcome uncertain…", core sends get "Delivery uncertain…"
        // (the wording says "thread" even for channel_send, and is
        // kept stable).
        let uncertain = || {
            OpenBotError::Uncertain(if write {
                "Outcome uncertain. Inspect the target before further action.".into()
            } else {
                "Delivery uncertain. Read the thread before considering a new send.".into()
            })
        };
        let token = self.session_token()?;
        let store = self.store()?;
        // Commit the reservation before doing I/O. No body or token
        // is stored: the digest binds the exact query, the receipt is
        // the peer's result (scrubbed first for operation writes).
        let digest = send_digest(&query);
        match store.reserve(&key, &digest)? {
            ReserveOutcome::Fresh => {}
            ReserveOutcome::Replay(receipt) => return Ok(receipt),
            ReserveOutcome::Conflict => {
                return Err(OpenBotError::Refused(
                    "Request ID is already bound to a different send".into(),
                ));
            }
            ReserveOutcome::Uncertain => {
                return Err(uncertain());
            }
        }
        // Dispatch (via the resilient helper):
        // through the watch peer when it is ready (no token in the
        // framed command), else the one-shot transport with the
        // token attached. The reservation above was committed
        // before any of this I/O, and the fallback only engages
        // before a framed command could be written, so the send
        // still executes at most once.
        let dispatched = self.dispatch(host_id, &query, &token).await;
        let result = match dispatched {
            Ok(result) => result,
            // A peer preflight refusal is safe to surface as-is; the
            // reservation stays for the same UUID + inputs.
            Err(e @ OpenBotError::Refused(_)) => return Err(e),
            Err(_) => return Err(uncertain()),
        };
        // Result validation order: the peer must echo the
        // request id, then the op-specific acceptance shape. Any
        // failure lands in the same uncertain bucket as a transport
        // error — the send may have happened.
        let validated = (|| -> Result<Value, OpenBotError> {
            if result.get("clientMessageId").and_then(|v| v.as_str()) != Some(key.as_str()) {
                return Err(uncertain());
            }
            if write {
                return scrub_receipt(&query, &result).map_err(|_| uncertain());
            }
            if op == "channel_send" {
                let channel_ok = result.get("accepted") == Some(&json!(true))
                    && result.get("channelId") == query.get("channelId");
                if !channel_ok {
                    return Err(uncertain());
                }
                return Ok(result.clone());
            }
            if result
                .get("messageId")
                .is_none_or(|v| v.is_null() || v == &json!(""))
            {
                return Err(uncertain());
            }
            Ok(result.clone())
        })();
        let receipt = validated?;
        store.complete(&key, &receipt)?;
        Ok(receipt)
    }

    /// `send` op through the receipt store .
    /// Arg nulls are carried exactly as supplied,
    /// so the reservation digest is stable for the same inputs.
    pub async fn send_message(
        &self,
        host_id: &str,
        agent_id: &str,
        request_id: &str,
        text: &str,
        task_id: Option<&str>,
    ) -> Result<Value, OpenBotError> {
        self.run_receipted(
            "send",
            Some(host_id),
            json!({
                "agentId": agent_id,
                "taskId": task_id,
                "text": text,
                "clientMessageId": request_id,
            }),
        )
        .await
    }

    /// `channel_send` op through the receipt store.
    /// The parameter list mirrors the tool arguments one-for-one.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_channel_message(
        &self,
        host_id: &str,
        channel_id: &str,
        request_id: &str,
        text: &str,
        recipient_agent_id: Option<&str>,
        reply_to_message_id: Option<&str>,
        before_sequence: Option<u64>,
    ) -> Result<Value, OpenBotError> {
        self.run_receipted(
            "channel_send",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "clientMessageId": request_id,
                "text": text,
                "recipientAgentId": recipient_agent_id,
                "replyToMessageId": reply_to_message_id,
                "beforeSequence": before_sequence,
            }),
        )
        .await
    }

    /// Ingest API: fold one peer
    /// snapshot for a pinned host into the durable feed and refresh
    /// the host's in-memory status. Returns the change records the
    /// snapshot produced (the publisher's delivery payloads). Since
    /// phase 4 the watch jobs produce snapshots live through the
    /// same `apply_snapshot` path; this API remains for tests and
    /// operator-driven ingestion.
    pub fn ingest_snapshot(
        &self,
        host_id: &str,
        packet: &Value,
    ) -> Result<Vec<Value>, OpenBotError> {
        let policy = self.policy_or_err(None)?;
        let host = policy
            .hosts
            .get(host_id)
            .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
        let fingerprint = host.fingerprint.clone();
        let now = crate::util::now_secs();
        apply_snapshot(
            self.store()?,
            &self.event_status,
            host_id,
            &fingerprint,
            packet,
            now,
        )
    }

    /// The read_channel_events tool:
    /// ChannelEvents.read over the durable feed. Host order is the
    /// policy's sorted host order (policy-file
    /// insertion order; the values are the same set).
    pub fn read_channel_events(&self, after: i64, limit: i64) -> Result<Value, OpenBotError> {
        let policy = self.policy_or_err(None)?;
        let limit = limit.clamp(1, 100);
        let pins: Vec<(String, String)> = policy
            .hosts
            .iter()
            .map(|(id, host)| (id.clone(), host.fingerprint.clone()))
            .collect();
        let (fetched, floor, latest) = self.store()?.read_changes(&pins, after, limit)?;
        let more = fetched.len() as i64 > limit;
        let shown: Vec<Value> = fetched.into_iter().take(limit as usize).collect();
        let next_cursor = shown
            .last()
            .and_then(|e| e.get("eventId").and_then(|v| v.as_i64()))
            .unwrap_or(after);
        let status = self.event_status.lock().unwrap();
        let hosts: Vec<Value> = pins
            .iter()
            .map(|(id, _)| {
                let mut entry = json!({"hostId": id});
                match status.get(id) {
                    Some(state) => {
                        if let (Some(entry_obj), Some(state_obj)) =
                            (entry.as_object_mut(), state.as_object())
                        {
                            for (k, v) in state_obj {
                                entry_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    None => entry["state"] = json!("not_started"),
                }
                entry
            })
            .collect();
        Ok(json!({
            "events": shown,
            "more": more,
            "latestEventId": latest.unwrap_or(0),
            "nextCursor": next_cursor,
            "gap": floor.is_some_and(|f| after < f - 1),
            "hosts": hosts,
        }))
    }

    /// `agents` op on a pinned host (policy engine added in phase 1).
    pub async fn list_agents(&self, host_id: &str) -> Result<Value, OpenBotError> {
        self.run_core("agents", Some(host_id), json!({})).await
    }

    pub async fn list_threads(&self, host_id: &str, agent_id: &str) -> Result<Value, OpenBotError> {
        self.run_core("threads", Some(host_id), json!({"agentId": agent_id}))
            .await
    }

    pub async fn read_messages(
        &self,
        host_id: &str,
        agent_id: &str,
        task_id: Option<&str>,
        after_message_id: Option<&str>,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "read",
            Some(host_id),
            json!({
                "agentId": agent_id,
                "taskId": task_id,
                "afterMessageId": after_message_id,
                "limit": limit,
            }),
        )
        .await
    }

    pub async fn list_channels(
        &self,
        host_id: &str,
        include_archived: bool,
    ) -> Result<Value, OpenBotError> {
        let mut result = self
            .run_core(
                "channels",
                Some(host_id),
                json!({"includeArchived": include_archived}),
            )
            .await?;
        // Enrichment: canPost per channel. There
        // is no per-room send allowlist, so every
        // unarchived room on the pinned host is postable.
        if let Some(channels) = result.get_mut("channels").and_then(|c| c.as_array_mut()) {
            for channel in channels.iter_mut() {
                let can_post = channel
                    .get("archived")
                    .and_then(|a| a.as_bool())
                    .map(|archived| !archived)
                    .unwrap_or(false);
                channel["canPost"] = json!(can_post);
            }
        }
        Ok(result)
    }

    pub async fn read_channel(
        &self,
        host_id: &str,
        channel_id: &str,
        before_sequence: Option<u64>,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "channel_read",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "beforeSequence": before_sequence,
                "limit": limit,
            }),
        )
        .await
    }

    pub async fn list_channel_tasks(
        &self,
        host_id: &str,
        channel_id: &str,
        owner_agent_id: Option<&str>,
        before_sequence: Option<u64>,
        offset: u64,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "channel_tasks",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "ownerAgentId": owner_agent_id,
                "beforeSequence": before_sequence,
                "offset": offset,
                "limit": limit,
            }),
        )
        .await
    }

    /// One operations tool (registered per host policy): the
    /// tool-layer validation runs first (validate_operation_args,
    /// including its transforms), then reads go through the plain
    /// policy gate and writes through the receipt store — the same
    /// run_receipted path as the core sends, no new send path.
    /// get_host_status additionally merges the
    /// policyTools enrichment.
    pub async fn run_operation(
        &self,
        client: Option<&str>,
        op: &str,
        host_id: &str,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        if !is_valid_id(host_id) {
            return Err(invalid_arg("host_id is not a valid Id"));
        }
        let args = validate_operation_args(op, args)?;
        if op == "get_host_status" {
            let mut result = self.run_core_as(client, op, Some(host_id), args).await?;
            let policy = self.policy_or_err(client)?;
            let host = policy
                .hosts
                .get(host_id)
                .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
            let mut tools: Vec<&str> = OPERATIONS_TOOLS
                .iter()
                .map(|name| name.strip_prefix("openbot.").unwrap_or(name))
                .filter(|name| visible(host, name))
                .collect();
            tools.sort_unstable();
            result["policyTools"] = json!(tools);
            return Ok(result);
        }
        if is_read_op(op) {
            return self.run_core_as(client, op, Some(host_id), args).await;
        }
        self.run_receipted_as(client, op, Some(host_id), args).await
    }
}

// ---- Operation tool argument validation (phase 3) ----
//
// Tool-layer validation (argument types, bounds and model
// validators). Arguments are validated before the tool body runs, so this runs
// before the policy gate in prepare_query — a malformed call is
// refused even for an unpinned host, exactly as documented. It also
// performs argument transforms: request_id becomes the
// canonical clientMessageId (change() sends str(UUID)), routine owner
// fields become agentId/channelId (the owner() helper; list_routines
// is the exception and keeps ownerKind/ownerId), the answers list
// becomes the {question_id: choices} map, and strip_whitespace field
// types (Name/Title/Text, Custom.expression) are trimmed in place.
// Fixed error strings are preserved verbatim; generic
// field failures use a short field-named message (the exact
// wording is not part of the wire behaviour).

fn invalid_arg(message: &str) -> OpenBotError {
    OpenBotError::Refused(message.into())
}

fn strict_int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
        _ => None,
    }
}

fn present<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    args.get(key).filter(|v| !v.is_null())
}

fn check_id(value: &Value, field: &str) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if is_valid_id(s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not a valid Id"))),
    }
}

fn check_digest(value: &Value, field: &str) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if is_valid_digest(s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not a valid Digest"))),
    }
}

fn check_int_range(value: &Value, field: &str, min: i64, max: i64) -> Result<(), OpenBotError> {
    match strict_int(value) {
        Some(n) if (min..=max).contains(&n) => Ok(()),
        _ => Err(invalid_arg(&format!(
            "{field} must be an integer between {min} and {max}"
        ))),
    }
}

/// Sequence: 0 ..= 2^53-1 (operations.Sequence).
fn check_sequence(value: &Value, field: &str) -> Result<(), OpenBotError> {
    check_int_range(value, field, 0, 9_007_199_254_740_991)
}

fn check_text(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
    nonblank: bool,
) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s)
            if (min..=max).contains(&s.chars().count())
                && (!nonblank || s.chars().any(|c| !c.is_whitespace())) =>
        {
            Ok(())
        }
        _ => Err(invalid_arg(&format!(
            "{field} must be between {min} and {max} characters"
        ))),
    }
}

fn check_enum(value: &Value, field: &str, allowed: &[&str]) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if allowed.contains(&s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not an allowed value"))),
    }
}

fn check_bool(value: &Value, field: &str) -> Result<(), OpenBotError> {
    if value.is_boolean() {
        Ok(())
    } else {
        Err(invalid_arg(&format!("{field} must be a boolean")))
    }
}

fn check_pending_id(value: &Value) -> Result<(), OpenBotError> {
    match value {
        Value::String(s) if (1..=128).contains(&s.chars().count()) => Ok(()),
        Value::Number(_) => check_int_range(
            value,
            "pendingId",
            -9_007_199_254_740_991,
            9_007_199_254_740_991,
        ),
        _ => Err(invalid_arg("pendingId is not a valid PendingId")),
    }
}

fn check_hour(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let ok = value.as_str().is_some_and(|s| {
        let b = s.as_bytes();
        b.len() == 5
            && b[2] == b':'
            && b[..2].iter().all(|c| c.is_ascii_digit())
            && b[3..].iter().all(|c| c.is_ascii_digit())
            && s[..2].parse::<u32>().is_ok_and(|h| h <= 23)
            && s[3..].parse::<u32>().is_ok_and(|m| m <= 59)
    });
    if ok {
        Ok(())
    } else {
        Err(invalid_arg(&format!(
            "{field} must be a 24-hour HH:MM time"
        )))
    }
}

fn valid_calendar_date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (year, month, day) = (
        parts[0].parse::<i64>().unwrap_or(0),
        parts[1].parse::<i64>().unwrap_or(0),
        parts[2].parse::<i64>().unwrap_or(0),
    );
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= days[(month - 1) as usize]
}

/// AwareDatetime, approximated: an ISO date + time carrying a UTC
/// offset (`Z` or ±HH:MM). More spellings could be accepted; the peer
/// only ever sees this serialised form.
fn check_aware_datetime(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let ok = value.as_str().is_some_and(|s| {
        let (date, rest) = match s.split_once(['T', ' ']) {
            Some(pair) => pair,
            None => return false,
        };
        if !valid_calendar_date(date) {
            return false;
        }
        let time_len = rest.find(['Z', '+', '-']).unwrap_or(usize::MAX);
        if time_len == usize::MAX {
            return false;
        }
        let (time, offset) = rest.split_at(time_len);
        let tparts: Vec<&str> = time.split(':').collect();
        let time_ok = (tparts.len() == 2 || tparts.len() == 3)
            && tparts[0].len() == 2
            && tparts[0].parse::<u32>().is_ok_and(|h| h <= 23)
            && tparts[1].len() == 2
            && tparts[1].parse::<u32>().is_ok_and(|m| m <= 59)
            && (tparts.len() == 2
                || tparts[2].split('.').next().is_some_and(|sec| {
                    sec.len() == 2 && sec.parse::<u32>().is_ok_and(|v| v <= 60)
                }));
        let offset_ok = offset == "Z" || {
            let b = offset.as_bytes();
            b.len() == 6
                && (b[0] == b'+' || b[0] == b'-')
                && b[3] == b':'
                && offset[1..3].parse::<u32>().is_ok_and(|h| h <= 23)
                && offset[4..6].parse::<u32>().is_ok_and(|m| m <= 59)
        };
        time_ok && offset_ok
    });
    if ok {
        Ok(())
    } else {
        Err(invalid_arg(&format!(
            "{field} must be a timezone-aware datetime"
        )))
    }
}

/// IANA zone check using the IANA tz database: names are resolved
/// names against the system tz database (or the tzdata package); this
/// checks the same system database. Path-shaped names are rejected
/// the way ZoneInfo rejects them.
fn check_timezone(value: &Value) -> Result<(), OpenBotError> {
    let Some(name) = value.as_str() else {
        return Err(invalid_arg("timezone must be a string"));
    };
    if name.is_empty()
        || name.chars().count() > 128
        || name.starts_with('/')
        || name.contains('\\')
        || name.split('/').any(|part| part == ".." || part.is_empty())
    {
        return Err(invalid_arg("Use an IANA time zone"));
    }
    let path = std::path::Path::new("/usr/share/zoneinfo").join(name);
    if path.is_file() {
        Ok(())
    } else {
        Err(invalid_arg("Use an IANA time zone"))
    }
}

fn check_no_extra(object: &Value, allowed: &[&str], field: &str) -> Result<(), OpenBotError> {
    match object.as_object() {
        Some(map) if map.keys().all(|k| allowed.contains(&k.as_str())) => Ok(()),
        Some(_) => Err(invalid_arg(&format!("{field} has an unknown field"))),
        None => Err(invalid_arg(&format!("{field} must be an object"))),
    }
}

fn check_int_list(
    value: &Value,
    field: &str,
    min_len: usize,
    max_len: usize,
    min: i64,
    max: i64,
) -> Result<(), OpenBotError> {
    match value.as_array() {
        Some(items)
            if (min_len..=max_len).contains(&items.len())
                && items
                    .iter()
                    .all(|i| strict_int(i).is_some_and(|n| (min..=max).contains(&n))) =>
        {
            Ok(())
        }
        _ => Err(invalid_arg(&format!("{field} is not a valid list"))),
    }
}

fn check_schedule(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let Some(kind) = value.get("kind").and_then(|k| k.as_str()) else {
        return Err(invalid_arg(&format!("{field} must be a schedule object")));
    };
    match kind {
        "hourly" => {
            check_no_extra(value, &["kind", "minute"], field)?;
            check_int_range(&value["minute"], "minute", 0, 59)
        }
        "daily" | "weekdays" => {
            check_no_extra(value, &["kind", "time"], field)?;
            check_hour(&value["time"], "time")
        }
        "weekly" => {
            check_no_extra(value, &["kind", "weekday", "time"], field)?;
            check_int_range(&value["weekday"], "weekday", 0, 6)?;
            check_hour(&value["time"], "time")
        }
        "monthly" => {
            check_no_extra(value, &["kind", "day", "time"], field)?;
            check_int_range(&value["day"], "day", 1, 31)?;
            check_hour(&value["time"], "time")
        }
        "once" => {
            check_no_extra(value, &["kind", "date", "time"], field)?;
            match value["date"].as_str() {
                Some(date) if valid_calendar_date(date) => {}
                _ => return Err(invalid_arg("date must be a valid calendar date")),
            }
            check_hour(&value["time"], "time")
        }
        "interval" => {
            check_no_extra(value, &["kind", "amount", "unit", "anchorAt"], field)?;
            check_int_range(&value["amount"], "amount", 1, 100_000)?;
            check_enum(&value["unit"], "unit", &["minutes", "hours", "days"])?;
            if value["unit"].as_str() == Some("minutes")
                && strict_int(&value["amount"]).is_some_and(|n| n < 3)
            {
                return Err(invalid_arg("The minimum interval is three minutes"));
            }
            check_aware_datetime(&value["anchorAt"], "anchorAt")
        }
        "custom" => {
            check_no_extra(value, &["kind", "expression"], field)?;
            check_text(&value["expression"], "expression", 1, 255, false)
        }
        "advanced" => {
            check_no_extra(value, &["kind", "months", "days", "time"], field)?;
            check_int_list(&value["months"], "months", 1, 12, 1, 12)?;
            let days = &value["days"];
            match days.get("kind").and_then(|k| k.as_str()) {
                Some("every-day") => check_no_extra(days, &["kind"], "days")?,
                Some("days-of-week") => {
                    check_no_extra(days, &["kind", "days"], "days")?;
                    check_int_list(&days["days"], "days", 1, 7, 0, 6)?;
                }
                Some("days-of-month") => {
                    check_no_extra(days, &["kind", "days"], "days")?;
                    check_int_list(&days["days"], "days", 1, 31, 1, 31)?;
                }
                _ => return Err(invalid_arg("days must be a schedule days object")),
            }
            let time = &value["time"];
            match time.get("kind").and_then(|k| k.as_str()) {
                Some("at-time") => {
                    check_no_extra(time, &["kind", "time"], "time")?;
                    check_hour(&time["time"], "time")?;
                }
                Some("every") => {
                    check_no_extra(time, &["kind", "amount", "unit"], "time")?;
                    check_int_range(&time["amount"], "amount", 1, 100_000)?;
                    check_enum(&time["unit"], "unit", &["minutes", "hours"])?;
                    if time["unit"].as_str() == Some("minutes")
                        && strict_int(&time["amount"]).is_some_and(|n| n < 3)
                    {
                        return Err(invalid_arg("The minimum interval is three minutes"));
                    }
                }
                _ => return Err(invalid_arg("time must be a schedule time object")),
            }
            Ok(())
        }
        _ => Err(invalid_arg(&format!(
            "{field} has an unknown schedule kind"
        ))),
    }
}

/// operations.Routine (create_routine's `changes` payload).
fn check_routine(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "instruction",
            "timezone",
            "schedule",
            "active",
            "runIn",
            "missedPolicy",
            "limitPolicy",
        ],
        "routine",
    )?;
    check_text(&value["name"], "name", 1, 80, false)?;
    check_text(&value["instruction"], "instruction", 1, 32_000, true)?;
    check_timezone(&value["timezone"])?;
    check_schedule(&value["schedule"], "schedule")?;
    if let Some(active) = present(value, "active") {
        check_bool(active, "active")?;
    }
    if let Some(run_in) = present(value, "runIn") {
        check_enum(run_in, "runIn", &["chat", "thread"])?;
    }
    if let Some(policy) = present(value, "missedPolicy") {
        check_enum(policy, "missedPolicy", &["skip", "run-once"])?;
    }
    if let Some(policy) = present(value, "limitPolicy") {
        check_enum(policy, "limitPolicy", &["skip", "wait"])?;
    }
    Ok(())
}

/// The Patch base rule: at least one non-null change.
fn check_patch_nonempty(value: &Value) -> Result<(), OpenBotError> {
    match value.as_object() {
        Some(map) if map.values().any(|v| !v.is_null()) => Ok(()),
        _ => Err(invalid_arg("Supply at least one change")),
    }
}

fn check_routine_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "instruction",
            "active",
            "schedule",
            "runIn",
            "missedPolicy",
            "limitPolicy",
        ],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(instruction) = present(value, "instruction") {
        check_text(instruction, "instruction", 1, 32_000, true)?;
    }
    if let Some(active) = present(value, "active") {
        check_bool(active, "active")?;
    }
    if let Some(schedule) = present(value, "schedule") {
        check_schedule(schedule, "schedule")?;
    }
    if let Some(run_in) = present(value, "runIn") {
        check_enum(run_in, "runIn", &["chat", "thread"])?;
    }
    if let Some(policy) = present(value, "missedPolicy") {
        check_enum(policy, "missedPolicy", &["skip", "run-once"])?;
    }
    if let Some(policy) = present(value, "limitPolicy") {
        check_enum(policy, "limitPolicy", &["skip", "wait"])?;
    }
    Ok(())
}

fn check_profile_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "title",
            "description",
            "notifications",
            "provider",
            "model",
            "reasoningEffort",
        ],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(title) = present(value, "title") {
        check_text(title, "title", 1, 120, false)?;
    }
    if let Some(description) = present(value, "description") {
        check_text(description, "description", 0, 2_000, false)?;
    }
    if let Some(notifications) = present(value, "notifications") {
        check_bool(notifications, "notifications")?;
    }
    if let Some(provider) = present(value, "provider") {
        check_id(provider, "provider")?;
    }
    if let Some(model) = present(value, "model") {
        check_text(model, "model", 1, 160, false)?;
    }
    if let Some(effort) = present(value, "reasoningEffort") {
        check_enum(
            effort,
            "reasoningEffort",
            &[
                "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
            ],
        )?;
    }
    if present(value, "model").is_some() != present(value, "provider").is_some() {
        return Err(invalid_arg("Specify both provider and model"));
    }
    Ok(())
}

fn check_channel_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &["name", "title", "instructions", "leadAgentId", "members"],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(title) = present(value, "title") {
        check_text(title, "title", 1, 120, false)?;
    }
    if let Some(instructions) = present(value, "instructions") {
        check_text(instructions, "instructions", 0, 2_000, false)?;
    }
    if let Some(lead) = present(value, "leadAgentId") {
        check_id(lead, "leadAgentId")?;
    }
    if let Some(members) = present(value, "members") {
        check_id_list(members, "members", 1, 100)?;
    }
    Ok(())
}

fn check_id_list(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
) -> Result<Vec<String>, OpenBotError> {
    match value.as_array() {
        Some(items) if (min..=max).contains(&items.len()) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                check_id(item, field)?;
                out.push(item.as_str().unwrap_or_default().to_string());
            }
            Ok(out)
        }
        _ => Err(invalid_arg(&format!(
            "{field} must be a list of {min} to {max} Ids"
        ))),
    }
}

/// UUID parsing as change() applies it: braces / urn prefix /
/// missing hyphens / upper case all canonicalise via str(UUID).
fn canonicalize_uuid(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    if let Some(rest) = s.strip_prefix("urn:uuid:") {
        s = rest.to_string();
    }
    if s.starts_with('{') && s.ends_with('}') {
        s = s[1..s.len() - 1].to_string();
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hex = hex.to_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Custom schedule expressions are a strip type too, nested inside
/// the schedule object.
fn trim_schedule_expression(changes: &mut Value) {
    if changes
        .get("schedule")
        .and_then(|s| s.get("kind"))
        .and_then(|k| k.as_str())
        == Some("custom")
        && let Some(schedule) = changes.get_mut("schedule")
    {
        trim_field(schedule, "expression");
    }
}

/// Trim a strip_whitespace field in place (Name/Title/Text types and
/// the broadcast text), as the validation layer hands the stripped value onward.
fn trim_field(args: &mut Value, key: &str) {
    if let Some(text) = args
        .get_mut(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
    {
        args[key] = json!(text.trim());
    }
}

/// Validate + transform one operations call's arguments. `args` uses
/// the query field names (camelCase), as the tool handlers
/// build them; the returned object is what prepare_query gates and
/// the peer receives.
pub fn validate_operation_args(op: &str, mut args: Value) -> Result<Value, OpenBotError> {
    if !is_operation_tool(op) {
        return Err(invalid_arg("Unknown operation"));
    }
    // Ids shared by many ops.
    for key in [
        "agentId",
        "channelId",
        "workflowId",
        "routineId",
        "taskId",
        "turnId",
        "deliveryId",
        "waitId",
        "runId",
        "stepId",
        "recipientAgentId",
        "expectedTurnId",
        "leadAgentId",
    ] {
        if let Some(value) = present(&args, key) {
            check_id(value, key)?;
        }
    }
    if let Some(digest) = present(&args, "reviewDigest") {
        check_digest(digest, "reviewDigest")?;
    }
    if let Some(pending) = present(&args, "pendingId") {
        check_pending_id(pending)?;
    }
    if let Some(offset) = present(&args, "offset") {
        check_sequence(offset, "offset")?;
    }
    // Per-op limit flavour: Page (1..10) vs Limit (1..50).
    if let Some(limit) = present(&args, "limit") {
        let max = match op {
            "list_agent_activity" | "list_pending_questions" | "list_routines" => 10,
            _ => 50,
        };
        check_int_range(limit, "limit", 1, max)?;
    }
    if let Some(revision) = present(&args, "expectedRevision") {
        check_sequence(revision, "expectedRevision")?;
    }
    if let Some(before) = present(&args, "beforeSequence") {
        check_sequence(before, "beforeSequence")?;
    }
    for key in ["name", "title", "text"] {
        trim_field(&mut args, key);
    }

    match op {
        // ---- reads ----
        "get_host_status" | "get_agent_profile" | "list_agent_skills" | "list_agent_waits"
        | "get_usage" => {}
        "list_models" | "list_workflows" => {}
        "list_attention" => {
            if let Some(kind) = present(&args, "kind") {
                check_enum(
                    kind,
                    "kind",
                    &["approval", "question", "takeover", "failed", "reply"],
                )?;
            }
        }
        "list_agent_activity" | "list_pending_questions" | "list_queue" => {}
        "list_archived_threads" => {
            if let Some(before) = present(&args, "before") {
                check_no_extra(before, &["updatedAt", "threadId"], "before")?;
                check_text(&before["updatedAt"], "updatedAt", 1, 160, false)?;
                check_id(&before["threadId"], "threadId")?;
            }
        }
        "read_message_page" => {
            if let Some(before) = present(&args, "before") {
                check_text(before, "before", 1, 1024, false)?;
            }
            if present(&args, "taskId").is_some() && present(&args, "before").is_none() {
                return Err(invalid_arg("Supply a task message ID from read_messages"));
            }
        }
        "read_agent_instructions" => {}
        "read_pending_approval" => {}
        "list_routines" => {
            check_enum(&args["ownerKind"], "ownerKind", &["agent", "channel"])?;
            if let Some(owner_id) = present(&args, "ownerId") {
                check_id(owner_id, "ownerId")?;
            }
        }
        "read_routine" | "list_routine_runs" | "list_webhook_activity" => {
            map_routine_owner(&mut args)?;
        }
        "read_workflow" => {}
        "list_workflow_runs" => {
            if let Some(before) = present(&args, "before") {
                check_text(before, "before", 1, 160, false)?;
            }
        }
        "read_workflow_run" => {}
        // ---- writes ----
        _ => {
            let raw = args
                .get("clientMessageId")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let canonical = canonicalize_uuid(&raw)
                .ok_or_else(|| invalid_arg("Input should be a valid UUID"))?;
            args["clientMessageId"] = json!(canonical);
        }
    }

    match op {
        "respond_to_approval" => {
            check_enum(&args["decision"], "decision", &["accept", "decline"])?;
        }
        "answer_question" => {
            let answers = args
                .get("answers")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if answers.is_empty() || answers.len() > 32 {
                return Err(invalid_arg("answers must be a list of 1 to 32 answers"));
            }
            let mut mapped = serde_json::Map::new();
            let mut total = 0usize;
            for answer in &answers {
                check_no_extra(answer, &["question_id", "choices"], "answers")?;
                check_id(&answer["question_id"], "question_id")?;
                let question = answer["question_id"].as_str().unwrap_or_default();
                let choices = answer
                    .get("choices")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if choices.is_empty() || choices.len() > 32 {
                    return Err(invalid_arg("choices must be a list of 1 to 32 answers"));
                }
                let mut texts = Vec::with_capacity(choices.len());
                for choice in &choices {
                    // Text strips before its length check (strip first, then check length).
                    let text = choice.as_str().unwrap_or_default().trim().to_string();
                    check_text(&json!(text), "choices", 1, 8000, false)?;
                    total += text.chars().count();
                    texts.push(json!(text));
                }
                if mapped.insert(question.to_string(), json!(texts)).is_some() {
                    return Err(invalid_arg("Duplicate question or answers too long"));
                }
            }
            if total > 32_000 {
                return Err(invalid_arg("Duplicate question or answers too long"));
            }
            args["answers"] = Value::Object(mapped);
        }
        "update_agent_instructions" => {
            check_text(&args["text"], "text", 1, 32_000, true)?;
        }
        "update_agent_profile" => {
            // ProfilePatch name/title are strip types: trim first.
            if let Some(changes) = args.get_mut("changes") {
                for key in ["name", "title"] {
                    trim_field(changes, key);
                }
            }
            check_profile_patch(&args["changes"])?;
        }
        "cancel_wait" | "stop_workflow_run" => {}
        "start_thread" => {
            check_text(&args["text"], "text", 1, 8000, false)?;
        }
        "control_thread" => {
            check_enum(&args["action"], "action", &["stop", "close", "reopen"])?;
        }
        "rename_thread" => {
            check_text(&args["title"], "title", 1, 120, false)?;
        }
        "control_turn" => {
            check_enum(
                &args["action"],
                "action",
                &["interrupt", "retry", "acknowledge_failure"],
            )?;
        }
        "control_queued_message" => {
            check_enum(&args["action"], "action", &["cancel", "steer", "update"])?;
            let action = args["action"].as_str().unwrap_or_default().to_string();
            let has_text = present(&args, "text").is_some();
            let has_turn = present(&args, "expectedTurnId").is_some();
            if (action == "update") != has_text || (action == "steer") != has_turn {
                return Err(invalid_arg(
                    "Supply only the fields for the selected queue action",
                ));
            }
            if let Some(text) = present(&args, "text") {
                check_text(text, "text", 1, 8000, false)?;
            }
        }
        "reorder_queue" => {
            let ids = check_id_list(&args["deliveryIds"], "deliveryIds", 1, 100)?;
            let mut unique = ids.clone();
            unique.sort();
            unique.dedup();
            if unique.len() != ids.len() {
                return Err(invalid_arg("Duplicate delivery IDs"));
            }
        }
        "control_channel_task" => {
            check_enum(
                &args["action"],
                "action",
                &["stop", "resume", "reassign", "cancel"],
            )?;
            let reassign = args["action"].as_str() == Some("reassign");
            if reassign != present(&args, "recipientAgentId").is_some() {
                return Err(invalid_arg("Specify a recipient only for reassignment"));
            }
        }
        "update_channel" => {
            if let Some(changes) = args.get_mut("changes") {
                for key in ["name", "title"] {
                    trim_field(changes, key);
                }
            }
            check_channel_patch(&args["changes"])?;
        }
        "set_channel_archived" => {
            check_bool(&args["archived"], "archived")?;
        }
        "set_workflow_paused" => {
            check_bool(&args["paused"], "paused")?;
        }
        "start_workflow" | "retry_workflow_step" => {}
        "decide_workflow_step" => {
            check_bool(&args["approved"], "approved")?;
        }
        "create_routine" => {
            let owner_kind = map_routine_owner(&mut args)?;
            if let Some(changes) = args.get_mut("changes") {
                trim_field(changes, "name");
                trim_schedule_expression(changes);
            }
            check_routine(&args["changes"])?;
            let changes = args["changes"].clone();
            if owner_kind == "channel" && present(&changes, "runIn").is_some() {
                return Err(invalid_arg("Channel routines cannot set runIn"));
            }
        }
        "update_routine" => {
            let owner_kind = map_routine_owner(&mut args)?;
            if let Some(changes) = args.get_mut("changes") {
                trim_field(changes, "name");
                trim_schedule_expression(changes);
            }
            check_routine_patch(&args["changes"])?;
            let changes = args["changes"].clone();
            if owner_kind == "channel" && present(&changes, "runIn").is_some() {
                return Err(invalid_arg("Channel routines cannot set runIn"));
            }
        }
        "test_routine" | "delete_routine" => {
            map_routine_owner(&mut args)?;
        }
        "create_agent" => {
            check_text(&args["name"], "name", 1, 80, false)?;
            check_text(&args["description"], "description", 0, 2_000, false)?;
            trim_field(&mut args, "initialMessage");
            check_text(&args["initialMessage"], "initialMessage", 1, 8000, false)?;
            if present(&args, "provider").is_some() != present(&args, "model").is_some() {
                return Err(invalid_arg("Specify both provider and model"));
            }
            if let Some(provider) = present(&args, "provider") {
                check_id(provider, "provider")?;
            }
            if let Some(model) = present(&args, "model") {
                check_text(model, "model", 1, 160, false)?;
            }
        }
        "create_channel" => {
            check_text(&args["name"], "name", 1, 80, false)?;
            check_text(&args["title"], "title", 1, 120, false)?;
            check_text(&args["instructions"], "instructions", 0, 2_000, false)?;
            let members = check_id_list(&args["members"], "members", 1, 100)?;
            let lead = args["leadAgentId"].as_str().unwrap_or_default();
            let mut unique = members.clone();
            unique.sort();
            unique.dedup();
            if !members.iter().any(|m| m == lead) || unique.len() != members.len() {
                return Err(invalid_arg("Expected distinct members including the lead"));
            }
        }
        "broadcast_channel_message" => {
            check_text(&args["text"], "text", 1, 7990, false)?;
        }
        _ => {}
    }
    Ok(args)
}

/// Owner mapping for routine ops: ownerKind/ownerId
/// become exactly one of agentId/channelId in the query. Returns the
/// owner kind for the runIn rules.
fn map_routine_owner(args: &mut Value) -> Result<String, OpenBotError> {
    let kind = args
        .get("ownerKind")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    check_enum(&json!(kind), "ownerKind", &["agent", "channel"])?;
    let owner_id = args
        .get("ownerId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    check_id(&json!(owner_id), "ownerId")?;
    if let Some(object) = args.as_object_mut() {
        object.remove("ownerKind");
        object.remove("ownerId");
        let key = if kind == "agent" {
            "agentId"
        } else {
            "channelId"
        };
        object.insert(key.to_string(), json!(owner_id));
    }
    Ok(kind)
}

/// Conditional registration (operations.register): an operations tool
/// is listed only when some pinned host's policy makes it visible.
pub fn any_host_visible(policy: Option<&Policy>, op: &str) -> bool {
    match policy {
        Some(policy) => policy.hosts.values().any(|host| visible(host, op)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Phase 4: watch jobs + account surface ----

    fn one_host_policy() -> Policy {
        Policy::from_json(
            &json!({"hosts": {"one": {
                "fingerprint": "d".repeat(64),
                "send_to": ["a"],
                "channel_send_to": ["room"],
                "operations": {"inspect": true},
            }}})
            .to_string(),
        )
        .unwrap()
    }

    fn fast_watch_config() -> WatchConfig {
        WatchConfig {
            read_timeout: Duration::from_secs(5),
            call_timeout: Duration::from_secs(3),
            probe_interval: Duration::from_millis(50),
            backoff_initial: Duration::from_millis(20),
            backoff_max: Duration::from_millis(40),
            ready_grace: Duration::from_millis(50),
        }
    }

    /// The backoff sequence, pinned (round 3): consecutive
    /// failures double toward the cap; any stream that connected
    /// resets the next sleep AND the carried level to the initial
    /// delay, no matter how high the level had climbed.
    #[test]
    fn backoff_step_doubles_to_cap_and_resets_on_connect() {
        let config = WatchConfig {
            backoff_initial: Duration::from_secs(5),
            backoff_max: Duration::from_secs(30),
            ..WatchConfig::default()
        };
        // Failures: sleep the current level, carry double (capped).
        assert_eq!(
            backoff_step(Duration::from_secs(5), false, &config),
            (Duration::from_secs(5), Duration::from_secs(10))
        );
        assert_eq!(
            backoff_step(Duration::from_secs(10), false, &config),
            (Duration::from_secs(10), Duration::from_secs(20))
        );
        assert_eq!(
            backoff_step(Duration::from_secs(20), false, &config),
            (Duration::from_secs(20), Duration::from_secs(30))
        );
        assert_eq!(
            backoff_step(Duration::from_secs(30), false, &config),
            (Duration::from_secs(30), Duration::from_secs(30))
        );
        // A connected stream resets from any level.
        assert_eq!(
            backoff_step(Duration::from_secs(30), true, &config),
            (Duration::from_secs(5), Duration::from_secs(5))
        );
        assert_eq!(
            backoff_step(Duration::from_secs(5), true, &config),
            (Duration::from_secs(5), Duration::from_secs(5))
        );
    }

    /// Counting one-shot transport: watch tests assert it is never
    /// called while watch jobs are running .
    ///
    struct CountingTransport {
        calls: std::sync::Mutex<Vec<Value>>,
    }

    impl HostTransport for CountingTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.calls.lock().unwrap().push(query);
                Err(OpenBotError::Unavailable(
                    "one-shot transport must not be used".into(),
                ))
            })
        }
    }

    /// One-shot stub that succeeds: records every query and
    /// answers like a healthy standalone peer (round 3 fallback
    /// tests). `agents` returns a marker agent; `channel_send`
    /// echoes the acceptance shape run_receipted validates.
    struct FallbackTransport {
        calls: std::sync::Mutex<Vec<Value>>,
    }

    impl HostTransport for FallbackTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                let result = match query.get("op").and_then(|v| v.as_str()) {
                    Some("agents") => json!({"agents": [{"id": "oneshot", "name": "OneShot"}]}),
                    Some("channel_send") => json!({
                        "accepted": true,
                        "channelId": query.get("channelId").cloned().unwrap_or(Value::Null),
                        "clientMessageId":
                            query.get("clientMessageId").cloned().unwrap_or(Value::Null),
                    }),
                    _ => json!({}),
                };
                self.calls.lock().unwrap().push(query);
                Ok(result)
            })
        }
    }

    fn watch_test_module(
        dir: &std::path::Path,
        policy: Policy,
    ) -> (OpenBotModule, std::sync::Arc<CountingTransport>) {
        let counting = std::sync::Arc::new(CountingTransport {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let module = watch_test_module_with(
            dir,
            policy,
            counting.clone() as std::sync::Arc<dyn HostTransport>,
        );
        (module, counting)
    }

    fn watch_test_module_with(
        dir: &std::path::Path,
        policy: Policy,
        transport: std::sync::Arc<dyn HostTransport>,
    ) -> OpenBotModule {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let session = dir.join("session");
        std::fs::write(&session, "fixture-session").unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        OpenBotModule {
            transport: Some(transport),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.to_path_buf()),
            policy: Some(policy),
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            peer_binary: None,
            endpoints: None,
            policy_db: None,
            watch: WatchSupervisor::default(),
            change_sink: None,
        }
    }

    async fn wait_until(mut check: impl FnMut() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !check() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// In-process framed peer: each connect hands the test a fresh
    /// duplex peer end; the test drives lines itself.
    struct DuplexConnector {
        peers: std::sync::Arc<std::sync::Mutex<Vec<tokio::io::DuplexStream>>>,
        watch_lines: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
    }

    impl WatchConnector for DuplexConnector {
        fn connect<'a>(
            &'a self,
            watch_line: &'a Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<WatchSession, OpenBotError>> + Send + 'a>,
        > {
            let peers = self.peers.clone();
            let watch_lines = self.watch_lines.clone();
            let watch_line = watch_line.clone();
            Box::pin(async move {
                watch_lines.lock().unwrap().push(watch_line);
                let (server, peer) = tokio::io::duplex(64 * 1024);
                peers.lock().unwrap().push(peer);
                let (reader, writer) = tokio::io::split(server);
                Ok(WatchSession {
                    reader: Box::new(reader),
                    writer: Some(Box::new(writer)),
                    child: None,
                })
            })
        }
    }

    type SharedPeers = std::sync::Arc<std::sync::Mutex<Vec<tokio::io::DuplexStream>>>;
    type SharedLines = std::sync::Arc<std::sync::Mutex<Vec<Value>>>;

    fn duplex_connector() -> (std::sync::Arc<DuplexConnector>, SharedPeers, SharedLines) {
        let peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let watch_lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let connector = std::sync::Arc::new(DuplexConnector {
            peers: peers.clone(),
            watch_lines: watch_lines.clone(),
        });
        (connector, peers, watch_lines)
    }

    struct PeerIo {
        reader: tokio::io::BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    }

    fn peer_io(stream: tokio::io::DuplexStream) -> PeerIo {
        let (read_half, write_half) = tokio::io::split(stream);
        PeerIo {
            reader: tokio::io::BufReader::new(read_half),
            writer: write_half,
        }
    }

    impl PeerIo {
        async fn send(&mut self, value: &Value) {
            use tokio::io::AsyncWriteExt;
            let mut line = serde_json::to_vec(value).unwrap();
            line.push(b'\n');
            self.writer.write_all(&line).await.unwrap();
            self.writer.flush().await.unwrap();
        }

        /// Write bytes exactly as given (no newline added): the
        /// real peer's terminal line is unterminated, and the
        /// stream task must still consume it (at EOF).
        async fn send_raw(&mut self, bytes: &[u8]) {
            use tokio::io::AsyncWriteExt;
            self.writer.write_all(bytes).await.unwrap();
            self.writer.flush().await.unwrap();
        }

        async fn next_call(&mut self) -> Value {
            use tokio::io::AsyncBufReadExt;
            let mut line = String::new();
            let size =
                tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
                    .await
                    .expect("peer call timed out")
                    .unwrap();
            assert!(size > 0, "peer stream closed while awaiting a call");
            serde_json::from_str(&line).unwrap()
        }
    }

    fn snapshot(rooms: Vec<Value>, trigger: &str) -> Value {
        json!({"trigger": trigger, "rooms": rooms})
    }

    fn room_row(signature: &str, revision: i64) -> Value {
        json!({
            "id": "room", "name": "A room", "revision": revision,
            "signature": signature, "activeTasks": 2, "archived": false,
            "status": "completed", "lastAt": "2026-12-17T00:00:00Z",
        })
    }

    /// A room row built exactly the way the real peer's observer
    /// builds it (channels.mjs `observer`): the signature is the
    /// peer's own recipe — sha256 hex of the JSON array
    /// [revision, archived, activeTasks, openTasks, lastMessage] —
    /// and a channel with no last message carries status/lastAt as
    /// null. The hand-written fixtures never used the null shape;
    /// real hosts send it for every quiet channel.
    fn peer_room(
        id: &str,
        revision: i64,
        archived: bool,
        active_tasks: i64,
        open_tasks: i64,
        last_message: Value,
    ) -> Value {
        let signature = crate::util::sha256_hex(
            &serde_json::to_string(&json!([
                revision,
                archived,
                active_tasks,
                open_tasks,
                last_message
            ]))
            .unwrap(),
        );
        json!({
            "id": id,
            "name": format!("Room {id}"),
            "revision": revision,
            "archived": archived,
            "activeTasks": active_tasks,
            "status": last_message.get("status").cloned().unwrap_or(Value::Null),
            "lastAt": last_message.get("at").cloned().unwrap_or(Value::Null),
            "signature": signature,
        })
    }

    #[test]
    fn watch_line_classification_matches_peer_shapes() {
        // The shapes the peer emits (native.mjs), plus the
        // malformed-snapshot routing: a packet carrying `rooms`
        // always reaches record_snapshot's validation, even when
        // its trigger is wrong — that is the only route by which a
        // genuine "Invalid snapshot" can arise.
        assert_eq!(
            classify_watch_line(&json!({"trigger": "sync", "rooms": []})),
            WatchLine::Snapshot
        );
        assert_eq!(
            classify_watch_line(&json!({"trigger": "bogus", "rooms": []})),
            WatchLine::Snapshot
        );
        assert_eq!(
            classify_watch_line(&json!({"replyTo": "abc", "result": {}})),
            WatchLine::Reply("abc".to_string())
        );
        // A framed reply carrying an error is still a reply.
        assert_eq!(
            classify_watch_line(&json!({"replyTo": "abc", "error": "request_failed"})),
            WatchLine::Reply("abc".to_string())
        );
        // main()'s terminal lines (unterminated; the process exits
        // right after): the failure shape seen with real peers,
        // and the clean-stop shape.
        assert_eq!(
            classify_watch_line(&json!({"error": "remote_failed"})),
            WatchLine::TerminalError("remote_failed".to_string())
        );
        assert_eq!(
            classify_watch_line(&json!({"error": "host_mismatch"})),
            WatchLine::TerminalError("host_mismatch".to_string())
        );
        assert_eq!(
            classify_watch_line(&json!({"stopped": true})),
            WatchLine::TerminalStopped
        );
        assert_eq!(
            classify_watch_line(&json!({"type": "state", "state": "offline"})),
            WatchLine::Unexpected
        );
        assert_eq!(classify_watch_line(&json!("stray")), WatchLine::Unexpected);
    }

    #[tokio::test]
    async fn watch_framed_call_validates_peer_context() {
        let state = WatchHostState::new("d".repeat(64));
        let config = fast_watch_config();
        // A token key in the command is refused before any I/O
        // (ChannelEvents.call's 'Invalid peer context').
        let err = watch_framed_call(
            &state,
            &config,
            &json!({"op": "agents", "hostId": "one", "fingerprint": "d".repeat(64), "token": "x"}),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("Invalid peer context"), "{err}");
        // Wrong fingerprint: same refusal.
        let err = watch_framed_call(
            &state,
            &config,
            &json!({"op": "agents", "hostId": "one", "fingerprint": "e".repeat(64)}),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("Invalid peer context"), "{err}");
        // Valid context but no stream: the readiness wait fails
        // closed once the call budget elapses — here the sender is
        // alive but never ready, so the distinct not-ready error
        // surfaces instead of a silent success or a bare timeout.
        let mut config = fast_watch_config();
        config.call_timeout = Duration::from_millis(60);
        let err = watch_framed_call(
            &state,
            &config,
            &json!({"op": "agents", "hostId": "one", "fingerprint": "d".repeat(64)}),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not ready"), "{err}");
    }

    #[tokio::test]
    async fn watch_duplex_flow_dispatch_receipts_and_disconnect() {
        let dir = std::env::temp_dir().join(format!("openbot-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (module, counting) = watch_test_module(&dir, one_host_policy());
        let (connector, peers, watch_lines) = duplex_connector();
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        assert!(module.watch.is_running());

        // Peer driver: baseline snapshot, then answer framed calls
        // until told to disconnect.
        let driver_peers = peers.clone();
        let driver = tokio::spawn(async move {
            wait_until(
                || !driver_peers.lock().unwrap().is_empty(),
                "watch connection",
            )
            .await;
            let stream = driver_peers.lock().unwrap().remove(0);
            let mut io = peer_io(stream);
            io.send(&snapshot(vec![room_row(&"a".repeat(64), 4)], "sync"))
                .await;
            loop {
                let frame = io.next_call().await;
                let command = &frame["command"];
                let call_id = frame["callId"].as_str().unwrap().to_string();
                match command["op"].as_str().unwrap_or_default() {
                    "agents" => {
                        io.send(&json!({"replyTo": call_id, "result":
                            {"agents": [{"id": "a", "name": "Agent"}]}}))
                            .await;
                    }
                    "channels" => {
                        io.send(&json!({"replyTo": call_id, "result": {"channels": []}}))
                            .await;
                    }
                    "channel_send" => {
                        if command["text"].as_str() == Some("disconnect") {
                            // Peer dies mid-call: no reply, stream ends.
                            return;
                        }
                        io.send(&json!({"replyTo": call_id, "result": {
                            "accepted": true,
                            "channelId": command["channelId"],
                            "clientMessageId": command["clientMessageId"],
                        }}))
                        .await;
                    }
                    other => {
                        io.send(&json!({"replyTo": call_id, "error": "request_failed"}))
                            .await;
                        let _ = other;
                    }
                }
            }
        });

        // The watch request itself: op + pin + session token, and
        // nothing else (no credentials anywhere else in the flow).
        wait_until(|| !watch_lines.lock().unwrap().is_empty(), "watch line").await;
        {
            let lines = watch_lines.lock().unwrap();
            assert_eq!(lines[0]["op"], json!("watch"));
            assert_eq!(lines[0]["hostId"], json!("one"));
            assert_eq!(lines[0]["token"], json!("fixture-session"));
            assert_eq!(lines[0]["fingerprint"], json!("d".repeat(64)));
        }

        // Wait for the watch to become ready (round 3: dispatch
        // only waits a short grace for readiness before falling
        // back, so calling earlier would race the first snapshot).
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| e["hosts"][0]["state"] == json!("connected"))
                    .unwrap_or(false)
            },
            "watch ready",
        )
        .await;

        // Dispatch routes through the watch: reads succeed while
        // the one-shot transport is never touched.
        let agents = module.list_agents("one").await.unwrap();
        assert_eq!(agents["agents"][0]["id"], json!("a"));
        let channels = module.list_channels("one", false).await.unwrap();
        assert_eq!(channels["channels"], json!([]));
        assert!(counting.calls.lock().unwrap().is_empty());

        // The baseline landed: the host status in the read shape
        // reads connected with the room count (the
        // recorded status), before any change events exist.
        let events = module.read_channel_events(0, 10).unwrap();
        assert_eq!(events["hosts"][0]["state"], json!("connected"));
        assert_eq!(events["hosts"][0]["channels"], json!(1));

        // Receipted send through the framed path.
        let uuid = "123e4567-e89b-42d3-a456-426614174001";
        let receipt = module
            .send_channel_message("one", "room", uuid, "hello", None, None, None)
            .await
            .unwrap();
        assert_eq!(receipt["accepted"], json!(true));
        assert!(counting.calls.lock().unwrap().is_empty());

        // Roster probe row appears (probe uses the same framed
        // path; agents count 1).
        let store = module.store.clone().unwrap();
        wait_until(
            || store.roster_probe("one").is_some_and(|(_, _, n)| n == 1),
            "roster probe row",
        )
        .await;

        // Disconnect during a receipted send: uncertain, and the
        // retry with the same UUID stays uncertain — never resent.
        let uuid2 = "123e4567-e89b-42d3-a456-426614174002";
        let err = module
            .send_channel_message("one", "room", uuid2, "disconnect", None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("uncertain"), "{err}");
        let err = module
            .send_channel_message("one", "room", uuid2, "disconnect", None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("uncertain"), "{err}");
        assert!(counting.calls.lock().unwrap().is_empty());

        module.stop_watch().await;
        assert!(!module.watch.is_running());
        driver.abort();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Regression for a watch-peer readiness failure,
    /// updated for round 3: the watch peer process connects but
    /// never delivers a first snapshot, so readiness is never set.
    /// Rounds 1-2 required the call to fail with the distinct
    /// not-ready error; real deployments then showed watches flap
    /// for tens of seconds while a standalone peer connects in
    /// ~1s, so the contract now is: after a short readiness grace
    /// the call falls back to the one-shot transport and succeeds
    /// inside the same call budget — for plain reads AND for
    /// receipted sends, whose reservation/dedup semantics are
    /// unchanged (a replay with the same UUID returns the stored
    /// receipt without executing again). The framed path itself
    /// still fails not-ready when used directly (see
    /// watch_framed_call's own test above), and the host status
    /// still shows the watch is not connected.
    #[tokio::test]
    async fn watch_silent_peer_call_falls_back_to_one_shot() {
        let dir = std::env::temp_dir().join(format!("openbot-watch5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fallback = std::sync::Arc::new(FallbackTransport {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let module = watch_test_module_with(
            &dir,
            one_host_policy(),
            fallback.clone() as std::sync::Arc<dyn HostTransport>,
        );
        let (connector, peers, _watch_lines) = duplex_connector();
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        assert!(module.watch.is_running());
        // The peer connects (a stream exists) but stays silent: no
        // snapshot ever arrives, readiness is never set.
        wait_until(|| !peers.lock().unwrap().is_empty(), "watch connection").await;

        // Read: succeeds via the one-shot fallback, fast — the
        // framed path would have burned the whole 3s call budget
        // in the readiness wait and failed not-ready.
        let started = std::time::Instant::now();
        let agents = module
            .run_core("agents", Some("one"), json!({}))
            .await
            .unwrap();
        assert_eq!(agents["agents"][0]["id"], json!("oneshot"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "fallback must land well inside the call budget, took {:?}",
            started.elapsed()
        );
        {
            let calls = fallback.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "{calls:?}");
            // The one-shot query carries the session token and the
            // pinned context, exactly like the no-watch path.
            assert_eq!(calls[0]["op"], json!("agents"));
            assert_eq!(calls[0]["token"], json!("fixture-session"));
            assert_eq!(calls[0]["fingerprint"], json!("d".repeat(64)));
        }

        // Receipted send: also falls back, executes exactly once,
        // and the receipt is stored — a replay with the same UUID
        // returns it without touching the transport again.
        let uuid = "123e4567-e89b-42d3-a456-426614174005";
        let receipt = module
            .send_channel_message("one", "room", uuid, "hello", None, None, None)
            .await
            .unwrap();
        assert_eq!(receipt["accepted"], json!(true));
        assert_eq!(fallback.calls.lock().unwrap().len(), 2);
        let replay = module
            .send_channel_message("one", "room", uuid, "hello", None, None, None)
            .await
            .unwrap();
        assert_eq!(replay, receipt);
        assert_eq!(
            fallback.calls.lock().unwrap().len(),
            2,
            "receipt replay must not re-execute the send"
        );

        // The watch itself is still honestly reported as down.
        let hosts = module.read_channel_events(0, 1).unwrap();
        let status = &hosts["hosts"][0];
        assert_ne!(status["state"], json!("connected"), "{status}");

        module.stop_watch().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Regression for round 2 of the watch failure:
    /// after a healthy snapshot, the real
    /// peer's main() writes its terminal line —
    /// `{"error":"remote_failed"}`, NO trailing newline — and
    /// exits. The stream must end as a peer exit (supervisor
    /// retries, readiness cleared); the line must never be fed to
    /// record_snapshot, where it surfaced in the logs as
    /// "snapshot rejected: ... Invalid snapshot" and masqueraded
    /// as a snapshot-validation failure.
    #[tokio::test]
    async fn watch_terminal_line_ends_stream_not_as_snapshot() {
        let dir = std::env::temp_dir().join(format!("openbot-watch6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (module, counting) = watch_test_module(&dir, one_host_policy());
        let (connector, peers, _lines) = duplex_connector();
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        let driver_peers = peers.clone();
        let driver = tokio::spawn(async move {
            wait_until(
                || !driver_peers.lock().unwrap().is_empty(),
                "watch connection",
            )
            .await;
            let stream = driver_peers.lock().unwrap().remove(0);
            let mut io = peer_io(stream);
            io.send(&snapshot(
                vec![peer_room("room", 4, false, 2, 3, Value::Null)],
                "sync",
            ))
            .await;
            // Lines are folded in stream order, so the snapshot is
            // recorded before the terminal line is read. Then the
            // peer dies the way main() dies: the terminal line with
            // no trailing newline, then EOF (io drops with the
            // task).
            tokio::time::sleep(Duration::from_millis(300)).await;
            io.send_raw(b"{\"error\":\"remote_failed\"}").await;
        });
        // The snapshot landed: connected, and the baseline stayed
        // silent (no changes recorded).
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| e["hosts"][0]["state"] == json!("connected"))
                    .unwrap_or(false)
            },
            "connected status",
        )
        .await;
        // The terminal line ends the stream: the supervisor moves
        // the host to retrying and readiness clears. A call then
        // engages the round-3 one-shot fallback (the counting
        // transport records it and surfaces its own error) — not a
        // snapshot validation error, not a hang, and no longer the
        // bare not-ready failure of rounds 1-2.
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| e["hosts"][0]["state"] == json!("retrying"))
                    .unwrap_or(false)
            },
            "retrying status",
        )
        .await;
        let err = module.list_agents("one").await.unwrap_err();
        assert!(
            err.to_string()
                .contains("one-shot transport must not be used"),
            "expected the fallback transport's error, got: {err}"
        );
        assert_eq!(counting.calls.lock().unwrap().len(), 1);
        let events = module.read_channel_events(0, 10).unwrap();
        assert_eq!(events["events"], json!([]));
        module.stop_watch().await;
        driver.abort();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn watch_reconnects_and_status_exposes_staleness() {
        let dir = std::env::temp_dir().join(format!("openbot-watch2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (module, _counting) = watch_test_module(&dir, one_host_policy());

        // Before start: the not_started surface.
        let events = module.read_channel_events(0, 10).unwrap();
        assert_eq!(events["hosts"][0]["state"], json!("not_started"));

        // First connection EOFs immediately; second is driven.
        struct FlakyConnector {
            attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            peers: std::sync::Arc<std::sync::Mutex<Vec<tokio::io::DuplexStream>>>,
        }
        impl WatchConnector for FlakyConnector {
            fn connect<'a>(
                &'a self,
                _watch_line: &'a Value,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<WatchSession, OpenBotError>>
                        + Send
                        + 'a,
                >,
            > {
                let attempts = self.attempts.clone();
                let peers = self.peers.clone();
                Box::pin(async move {
                    let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (server, peer) = tokio::io::duplex(64 * 1024);
                    if attempt == 0 {
                        drop(peer); // immediate EOF: stream dies
                    } else {
                        peers.lock().unwrap().push(peer);
                    }
                    let (reader, writer) = tokio::io::split(server);
                    Ok(WatchSession {
                        reader: Box::new(reader),
                        writer: Some(Box::new(writer)),
                        child: None,
                    })
                })
            }
        }
        let peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let connector = std::sync::Arc::new(FlakyConnector {
            attempts: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            peers: peers.clone(),
        });
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );

        // While the peer is down the read shape says so: state
        // retrying with a retrySeconds field — no silent stale feed.
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| {
                        e["hosts"][0]["state"] == json!("retrying")
                            && e["hosts"][0].get("retrySeconds").is_some()
                    })
                    .unwrap_or(false)
            },
            "retrying status",
        )
        .await;

        // The reconnect delivers a snapshot: status flips to
        // connected with a lastSync stamp.
        wait_until(|| !peers.lock().unwrap().is_empty(), "reconnect peer").await;
        let stream = peers.lock().unwrap().remove(0);
        let mut io = peer_io(stream);
        io.send(&snapshot(vec![room_row(&"a".repeat(64), 4)], "sync"))
            .await;
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| {
                        e["hosts"][0]["state"] == json!("connected")
                            && e["hosts"][0].get("lastSync").is_some()
                    })
                    .unwrap_or(false)
            },
            "connected status",
        )
        .await;

        module.stop_watch().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn watch_pin_change_resets_baseline() {
        let dir = std::env::temp_dir().join(format!("openbot-watch3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Generation 1 under pin d…: baseline (silent), then one
        // change.
        let (module, _c) = watch_test_module(&dir, one_host_policy());
        let (connector, peers, _lines) = duplex_connector();
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        wait_until(|| !peers.lock().unwrap().is_empty(), "gen1 peer").await;
        let stream = peers.lock().unwrap().remove(0);
        let mut io = peer_io(stream);
        io.send(&snapshot(vec![room_row(&"a".repeat(64), 4)], "sync"))
            .await;
        io.send(&snapshot(vec![room_row(&"b".repeat(64), 5)], "event"))
            .await;
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| e["events"].as_array().map(|a| a.len()) == Some(1))
                    .unwrap_or(false)
            },
            "one recorded change",
        )
        .await;
        module.stop_watch().await;
        drop(module);

        // Generation 2: same store file, new pin e… — the
        // recording logic treats the first snapshot under the new pin as a
        // silent baseline, and reads under the new pin see none of
        // the old pin's changes.
        let mut policy2 = one_host_policy();
        policy2.hosts.get_mut("one").unwrap().fingerprint = "e".repeat(64);
        let (module2, _c2) = watch_test_module(&dir, policy2);
        let (connector2, peers2, _l2) = duplex_connector();
        module2.start_watch_with(
            connector2,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        wait_until(|| !peers2.lock().unwrap().is_empty(), "gen2 peer").await;
        let stream2 = peers2.lock().unwrap().remove(0);
        let mut io2 = peer_io(stream2);
        io2.send(&snapshot(vec![room_row(&"b".repeat(64), 5)], "sync"))
            .await;
        // Give the stream a beat to fold the snapshot, then check.
        wait_until(
            || {
                module2
                    .read_channel_events(0, 10)
                    .map(|e| e["hosts"][0]["state"] == json!("connected"))
                    .unwrap_or(false)
            },
            "gen2 connected",
        )
        .await;
        let events = module2.read_channel_events(0, 10).unwrap();
        assert_eq!(events["events"], json!([]), "new pin baseline is silent");
        module2.stop_watch().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    fn fixture_endpoints() -> EndpointSource {
        std::sync::Arc::new(|| {
            Ok(PeerEndpoints {
                api_url: "https://api.example.test".into(),
                signal_url: "wss://signal.example.test/v1/signal".into(),
            })
        })
    }

    #[tokio::test]
    async fn peer_refused_without_endpoints_and_given_them_when_set() {
        use crate::registry::{SETTING_OPENBOT_API_URL, SETTING_OPENBOT_SIGNAL_URL, set_setting};
        let db = std::sync::Arc::new(crate::db::Db::open_memory().unwrap());
        let source = endpoints_from_db(db.clone());
        // Unset: the module is disabled with a message that names the fix.
        let err = source().unwrap_err();
        assert!(matches!(err, OpenBotError::NotConfigured(_)));
        assert!(err.to_string().contains("STOA_OPENBOT_API_URL"), "{err}");
        let transport = NativePeerTransport::new("/nonexistent-peer.mjs".into(), source.clone());
        let err = transport.call(json!({"op": "hosts"})).await.unwrap_err();
        assert!(
            err.to_string().contains("STOA_OPENBOT_SIGNAL_URL"),
            "refused before any peer is started: {err}"
        );
        // Half configured is still unset.
        set_setting(
            &db,
            SETTING_OPENBOT_API_URL,
            Some("https://api.example.test/"),
        )
        .unwrap();
        assert!(source().is_err());
        set_setting(
            &db,
            SETTING_OPENBOT_SIGNAL_URL,
            Some("wss://signal.example.test/v1/signal"),
        )
        .unwrap();
        assert_eq!(
            source().unwrap(),
            PeerEndpoints {
                api_url: "https://api.example.test".into(),
                signal_url: "wss://signal.example.test/v1/signal".into()
            }
        );
        // Wrong shapes are refused; unset puts the module back to disabled.
        assert!(
            set_setting(
                &db,
                SETTING_OPENBOT_API_URL,
                Some("http://api.example.test")
            )
            .is_err()
        );
        assert!(
            set_setting(
                &db,
                SETTING_OPENBOT_SIGNAL_URL,
                Some("https://signal.example.test")
            )
            .is_err()
        );
        assert!(set_setting(&db, "openbot_other", Some("https://x.example.test")).is_err());
        set_setting(&db, SETTING_OPENBOT_API_URL, None).unwrap();
        assert!(source().is_err());
    }

    #[tokio::test]
    async fn watch_mock_peer_process_flow() {
        // One peer handles health and tools and ignores stray replies,
        // over a real Node child
        // process speaking the framed protocol.
        if std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("node not available; skipping mock peer process test");
            return;
        }
        let dir = std::env::temp_dir().join(format!("openbot-watch4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = dir.join("fixture.mjs");
        std::fs::write(
            &fixture,
            r#"
import {createInterface} from 'node:readline';
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
let n=0;
for await(const line of lines) {
  const q=JSON.parse(line);
  if(!n++) {
    if(q.op!=='watch'||q.token!=='fixture-session')process.exit(2);
    if(process.env.STOA_OPENBOT_API_URL!=='https://api.example.test'||
       process.env.STOA_OPENBOT_SIGNAL_URL!=='wss://signal.example.test/v1/signal')process.exit(4);
    console.log(JSON.stringify({trigger:'sync',rooms:[]}));
    continue;
  }
  const a=q.command;
  if(a.hostId!=='one'||a.token)process.exit(3);
  console.log(JSON.stringify({replyTo:'old',result:{agents:[]}}));
  if(a.op==='channel_send'&&a.text==='disconnect')process.exit(1);
  const result=a.op==='agents'?{agents:[{name:'lead'}]}:a.op==='channel_send'?
    {accepted:true,channelId:a.channelId,clientMessageId:a.clientMessageId}:{channels:[]};
  console.log(JSON.stringify({replyTo:q.callId,result}));
}
"#,
        )
        .unwrap();
        let (module, counting) = watch_test_module(&dir, one_host_policy());
        module.start_watch_with(
            std::sync::Arc::new(PeerWatchConnector::new(fixture, fixture_endpoints())),
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );

        // Wait for the watch to become ready (round 3: dispatch
        // only waits a short grace for readiness before falling
        // back, and a Node process spawn exceeds that grace).
        wait_until(
            || {
                module
                    .read_channel_events(0, 10)
                    .map(|e| e["hosts"][0]["state"] == json!("connected"))
                    .unwrap_or(false)
            },
            "watch ready",
        )
        .await;

        // One peer handles health and tools; stray replies ignored.
        let agents = module.list_agents("one").await.unwrap();
        assert_eq!(agents, json!({"agents": [{"name": "lead"}]}));
        let channels = module.list_channels("one", false).await.unwrap();
        assert_eq!(channels, json!({"channels": []}));
        let store = module.store.clone().unwrap();
        wait_until(
            || store.roster_probe("one").is_some_and(|(_, _, n)| n == 1),
            "roster probe row",
        )
        .await;

        let uuid = "123e4567-e89b-42d3-a456-426614174003";
        let receipt = module
            .send_channel_message("one", "room", uuid, "one", None, None, None)
            .await
            .unwrap();
        assert_eq!(receipt["accepted"], json!(true));
        // Same UUID, different room: refused (grant/digest), never resent.
        let err = module
            .send_channel_message("one", "another", uuid, "one", None, None, None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not allowed") || err.to_string().contains("already bound"),
            "{err}"
        );
        let uuid2 = "123e4567-e89b-42d3-a456-426614174004";
        let err = module
            .send_channel_message("one", "room", uuid2, "disconnect", None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("uncertain"), "{err}");
        let err = module
            .send_channel_message("one", "room", uuid2, "disconnect", None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("uncertain"), "{err}");
        assert!(counting.calls.lock().unwrap().is_empty());

        module.stop_watch().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- check_service (check cases) ----

    struct CheckTransport {
        hosts: Result<Value, OpenBotError>,
        agents_error_hosts: std::sync::Mutex<Vec<String>>,
        calls: std::sync::Mutex<Vec<Value>>,
    }

    impl HostTransport for CheckTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.calls.lock().unwrap().push(query.clone());
                match query["op"].as_str().unwrap_or_default() {
                    "hosts" => match &self.hosts {
                        Ok(value) => Ok(value.clone()),
                        Err(_) => Err(OpenBotError::Unavailable("discovery down".into())),
                    },
                    "agents" => {
                        let host = query["hostId"].as_str().unwrap_or_default();
                        if self
                            .agents_error_hosts
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|h| h == host)
                        {
                            return Err(OpenBotError::Unavailable("host down".into()));
                        }
                        Ok(json!({"agents": [{"id": "a", "name": "Agent"}]}))
                    }
                    _ => Err(OpenBotError::Unavailable("unexpected op".into())),
                }
            })
        }
    }

    fn check_test_module(
        dir: &std::path::Path,
        policy: Policy,
        transport: CheckTransport,
        with_session: bool,
    ) -> OpenBotModule {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        if with_session {
            let session = dir.join("session");
            std::fs::write(&session, "fixture-session").unwrap();
            std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        OpenBotModule {
            transport: Some(std::sync::Arc::new(transport) as std::sync::Arc<dyn HostTransport>),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.to_path_buf()),
            policy: Some(policy),
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            peer_binary: None,
            endpoints: None,
            policy_db: None,
            watch: WatchSupervisor::default(),
            change_sink: None,
        }
    }

    fn policy_with(hosts: Value) -> Policy {
        Policy::from_json(&json!({"hosts": hosts}).to_string()).unwrap()
    }

    #[tokio::test]
    async fn check_service_reports_connected_and_verified() {
        let dir = std::env::temp_dir().join(format!("openbot-check1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let transport = CheckTransport {
            hosts: Ok(json!({"hosts": [
                {"hostId": "one", "fingerprint": "d".repeat(64)},
            ]})),
            agents_error_hosts: std::sync::Mutex::new(Vec::new()),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let module = check_test_module(&dir, one_host_policy(), transport, true);
        let report = module.check_service().await.unwrap();
        assert_eq!(report["account"], json!("connected"));
        assert_eq!(report["enrolled"], json!(1));
        assert_eq!(report["verified"], json!([{"host": "one", "agents": 1}]));
        assert_eq!(report["failed"], json!([]));
        assert_eq!(report["optional_unavailable"], json!([]));
        assert_eq!(check_exit_code(&report), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn check_service_fingerprint_mismatch_always_fails() {
        let dir = std::env::temp_dir().join(format!("openbot-check2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Pin a*64 (optional host) while discovery reports d*64 at
        // the same ID: a different identity at a pinned ID fails
        // even for an optional host (check case).
        let policy = policy_with(json!({"one": {
            "fingerprint": "a".repeat(64), "required": false,
            "send_to": ["a"], "channel_send_to": ["room"],
            "operations": {"inspect": true},
        }}));
        let transport = CheckTransport {
            hosts: Ok(json!({"hosts": [
                {"hostId": "one", "fingerprint": "d".repeat(64)},
            ]})),
            agents_error_hosts: std::sync::Mutex::new(Vec::new()),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let module = check_test_module(&dir, policy, transport, true);
        let report = module.check_service().await.unwrap();
        assert_eq!(report["failed"], json!(["one"]));
        assert_eq!(report["verified"], json!([]));
        assert_eq!(check_exit_code(&report), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn check_service_optional_vs_required_unavailable() {
        for (required, expect_failed) in [(false, false), (true, true)] {
            let dir = std::env::temp_dir()
                .join(format!("openbot-check3-{}-{required}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let policy = policy_with(json!({
                "one": {
                    "fingerprint": "d".repeat(64),
                    "send_to": ["a"], "channel_send_to": ["room"],
                    "operations": {"inspect": true},
                },
                "asleep": {
                    "fingerprint": "a".repeat(64), "required": required,
                    "send_to": ["a"], "channel_send_to": ["room"],
                    "operations": {"inspect": true},
                },
            }));
            let transport = CheckTransport {
                hosts: Ok(json!({"hosts": [
                    {"hostId": "one", "fingerprint": "d".repeat(64)},
                ]})),
                agents_error_hosts: std::sync::Mutex::new(vec!["asleep".to_string()]),
                calls: std::sync::Mutex::new(Vec::new()),
            };
            let module = check_test_module(&dir, policy, transport, true);
            let report = module.check_service().await.unwrap();
            assert_eq!(report["verified"], json!([{"host": "one", "agents": 1}]));
            if expect_failed {
                assert_eq!(report["failed"], json!(["asleep"]));
                assert_eq!(report["optional_unavailable"], json!([]));
                assert_eq!(check_exit_code(&report), 1);
            } else {
                assert_eq!(report["failed"], json!([]));
                assert_eq!(report["optional_unavailable"], json!(["asleep"]));
                assert_eq!(check_exit_code(&report), 0);
            }
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn check_service_login_required_and_discovery_failed() {
        // No session file: login_required, exit 2, no transport use.
        let dir = std::env::temp_dir().join(format!("openbot-check4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let transport = CheckTransport {
            hosts: Ok(json!({"hosts": []})),
            agents_error_hosts: std::sync::Mutex::new(Vec::new()),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let module = check_test_module(&dir, one_host_policy(), transport, false);
        let report = module.check_service().await.unwrap();
        assert_eq!(report["account"], json!("login_required"));
        assert_eq!(check_exit_code(&report), 2);

        // Session present but discovery errors: discovery_failed, exit 1.
        let dir2 = std::env::temp_dir().join(format!("openbot-check5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let transport = CheckTransport {
            hosts: Err(OpenBotError::Unavailable("down".into())),
            agents_error_hosts: std::sync::Mutex::new(Vec::new()),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let module = check_test_module(&dir2, one_host_policy(), transport, true);
        let report = module.check_service().await.unwrap();
        assert_eq!(report["account"], json!("discovery_failed"));
        assert_eq!(check_exit_code(&report), 1);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    // ---- login (mock account API; no real credentials anywhere) ----

    struct ScriptPrompt {
        email: String,
        code: String,
    }

    impl LoginPrompt for ScriptPrompt {
        fn email(&mut self) -> Result<String, OpenBotError> {
            Ok(self.email.clone())
        }
        fn code(&mut self) -> Result<String, OpenBotError> {
            Ok(self.code.clone())
        }
    }

    /// Minimal canned HTTP/1.1 account server on loopback: records
    /// request bodies, answers by path. Returns (base, requests).
    fn mock_account(
        verify_body: Value,
        start_status: u16,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut content_length = None;
                // Read headers, then the body per Content-Length.
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if content_length.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let headers = String::from_utf8_lossy(&buf[..pos]).to_string();
                        content_length = headers
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .map(|len| (pos + 4, len));
                    }
                    if let Some((start, len)) = content_length
                        && buf.len() >= start + len
                    {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                recorded.lock().unwrap().push(text.clone());
                let (status, body) = if text.contains("/v1/auth/email/start") {
                    (start_status, json!({"challengeId": "ch-1"}).to_string())
                } else {
                    (200, verify_body.to_string())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (base, requests)
    }

    #[tokio::test]
    async fn login_flow_writes_private_session_and_reuses_device() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (base, requests) = mock_account(
            json!({"sessionToken": "fixture-token", "user": {"id": "u1"}}),
            200,
        );
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let mut prompt = ScriptPrompt {
            email: "operator@example.invalid".into(),
            code: "123456".into(),
        };
        login(&http, &base, &dir, "session", &mut prompt)
            .await
            .unwrap();
        let session_path = dir.join("session");
        assert_eq!(
            std::fs::read_to_string(&session_path).unwrap(),
            "fixture-token\n"
        );
        assert_eq!(
            std::fs::metadata(&session_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let device_path = dir.join(DEVICE_FILE_NAME);
        let device = std::fs::read_to_string(&device_path).unwrap();
        assert_eq!(
            std::fs::metadata(&device_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // The verify request carried the challenge, device id and
        // device name; the code went to the API only.
        {
            let recorded = requests.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert!(recorded[0].contains("\"email\":\"operator@example.invalid\""));
            assert!(recorded[1].contains("\"challengeId\":\"ch-1\""));
            assert!(recorded[1].contains(&format!("\"deviceId\":\"{}\"", device.trim())));
            assert!(recorded[1].contains("\"deviceName\":\"Stoa\""));
            assert!(recorded[1].contains("\"code\":\"123456\""));
        }
        // Second login reuses the same device id.
        let mut prompt2 = ScriptPrompt {
            email: "operator@example.invalid".into(),
            code: "654321".into(),
        };
        login(&http, &base, &dir, "session", &mut prompt2)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&device_path).unwrap(),
            device,
            "device id must be stable across logins"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn login_refuses_when_session_not_issued() {
        let dir = std::env::temp_dir().join(format!("openbot-login2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Token present but no user object: the
        // "Session was not issued" refusal, and no file is written.
        let (base, _requests) = mock_account(json!({"sessionToken": "fixture-token"}), 200);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let mut prompt = ScriptPrompt {
            email: "operator@example.invalid".into(),
            code: "123456".into(),
        };
        let err = login(&http, &base, &dir, "session", &mut prompt)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Session was not issued"), "{err}");
        assert!(!dir.join("session").exists());
        // HTTP failure on the challenge start: generic
        // account message, still no session file.
        let (base2, _r2) = mock_account(json!({}), 500);
        let mut prompt2 = ScriptPrompt {
            email: "operator@example.invalid".into(),
            code: "123456".into(),
        };
        let err = login(&http, &base2, &dir, "session", &mut prompt2)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Check account access, private file permissions and policy format."),
            "{err}"
        );
        assert!(!dir.join("session").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_private_file_discipline() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-priv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session");
        write_private_file(&path, "value-one").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "value-one\n");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_private_file(&path, "value-two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "value-two\n");
        // No temp siblings left behind.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["session".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn session_token_empty_file_is_no_session() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-sess-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session");
        std::fs::write(&path, "\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_session_token(&dir, "session").unwrap_err();
        assert!(err.to_string().contains("No OpenBot session"), "{err}");
        let missing = read_session_token(&dir, "absent").unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("Dedicated OpenBot sign-in required"),
            "{missing}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn decode_result_and_refusals() {
        assert_eq!(
            decode_answer(&json!({"result": {"hosts": []}})).unwrap(),
            json!({"hosts": []})
        );
        assert_eq!(
            decode_answer(&json!({"error": "scope_denied"}))
                .unwrap_err()
                .kind(),
            "refused"
        );
        assert_eq!(
            decode_answer(&json!({"error": "weird"}))
                .unwrap_err()
                .kind(),
            "unavailable"
        );
        assert_eq!(decode_answer(&json!({})).unwrap_err().kind(), "unavailable");
    }

    #[test]
    fn request_failure_names_status_class_not_body() {
        let http = decode_answer(&json!({
            "error": "request_failed", "httpStatus": 413, "failureClass": null
        }))
        .unwrap_err()
        .to_string();
        assert!(http.contains("Failure: HTTP 413."), "{http}");
        let transport = decode_answer(&json!({
            "error": "request_failed", "httpStatus": null, "failureClass": "transport"
        }))
        .unwrap_err()
        .to_string();
        assert!(transport.contains("Failure: transport."), "{transport}");
        // A body, or a class outside the two known shapes, is never shown.
        let body = decode_answer(&json!({
            "error": "request_failed", "httpStatus": 413, "body": "SECRET-BODY"
        }))
        .unwrap_err()
        .to_string();
        assert!(!body.contains("SECRET-BODY"), "{body}");
        let other = decode_answer(&json!({
            "error": "connect_failed", "httpStatus": 500
        }))
        .unwrap_err()
        .to_string();
        assert!(!other.contains("HTTP 500"), "{other}");
    }

    #[test]
    fn catalog_names_are_namespaced_and_unique() {
        let mut all: Vec<&str> = CORE_TOOLS.iter().chain(OPERATIONS_TOOLS).copied().collect();
        assert!(all.iter().all(|t| t.starts_with("openbot.")));
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), CORE_TOOLS.len() + OPERATIONS_TOOLS.len());
    }

    // ---- Policy engine matrices (fixtures: hosts "one" fully granted,
    // "two" no operations, "three" inspect-only). The
    // send_to / channel_send_to allowlist assertions encode the removal of the
    // gate (in this module). ----

    fn fixture_policy() -> Policy {
        let grants = json!({
            "inspect": true,
            "agents": {"a": ["work", "routines", "profile", "instructions",
                             "edit_instructions", "answers", "approvals", "decisions"]},
            "channels": {"room": ["tasks", "settings", "routines"]},
            "workflows": {"flow": ["control", "decisions"]},
            "create_agent_names": ["New"],
            "create_channel_members": ["a"],
            "broadcast_members": {"room": ["a"]},
        });
        let common = |operations: Value| {
            json!({
                "fingerprint": "d".repeat(64),
                "send_to": ["a"],
                "channel_send_to": ["room"],
                "operations": operations,
            })
        };
        Policy::from_json(
            &json!({"hosts": {
                "one": common(grants),
                "two": common(json!({})),
                "three": common(json!({"inspect": true})),
            }})
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn policy_validation_rejects_wildcards_and_bad_shapes() {
        // operations.Operations(agents={"*": ["work"]}) -> ValidationError
        assert!(
            Policy::from_json(
                &json!({"hosts": {"h": {
                    "fingerprint": "d".repeat(64),
                    "operations": {"inspect": true, "agents": {"*": ["work"]}},
                }}})
                .to_string()
            )
            .is_err()
        );
        // Bad fingerprint, unknown field, unknown grant literal, uppercase
        // fingerprint.
        let d64 = "d".repeat(64);
        for doc in [
            r#"{"hosts": {"h": {"fingerprint": "xyz"}}}"#.to_string(),
            format!(r#"{{"hosts": {{"h": {{"fingerprint": "{d64}", "bogus": 1}}}}}}"#),
            format!(
                r#"{{"hosts": {{"h": {{"fingerprint": "{d64}", "operations": {{"agents": {{"a": ["everything"]}}}}}}}}}}"#
            ),
            format!(
                r#"{{"hosts": {{"h": {{"fingerprint": "{}"}}}}}}"#,
                "D".repeat(64)
            ),
        ] {
            assert!(Policy::from_json(&doc).is_err(), "{doc}");
        }
    }

    #[test]
    fn policy_ignores_legacy_send_allowlists() {
        // send_to / channel_send_to are parsed so existing
        // policy files keep loading, but their contents are ignored —
        // entries that would have failed the old allowlist id-pattern
        // validation load fine, and sends are gated by the pin alone.
        let policy = Policy::from_json(
            &json!({"hosts": {"h": {
                "fingerprint": "d".repeat(64),
                "send_to": ["*"],
                "channel_send_to": ["not a valid id"],
            }}})
            .to_string(),
        )
        .unwrap();
        let query = prepare_query(
            &policy,
            "send",
            Some("h"),
            json!({"agentId": "anyone", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        let query = prepare_query(
            &policy,
            "channel_send",
            Some("h"),
            json!({"channelId": "anywhere", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
    }

    #[test]
    fn visible_matrix_matches_expected() {
        let policy = fixture_policy();
        let ops: Vec<&str> = OPERATIONS_TOOLS
            .iter()
            .map(|t| t.strip_prefix("openbot.").unwrap())
            .collect();
        // Host "two" (no operations): nothing visible.
        assert!(ops.iter().all(|op| !visible(&policy.hosts["two"], op)));
        // Host "three" (inspect only): exactly the INSPECT set.
        let three: Vec<&&str> = ops
            .iter()
            .filter(|op| visible(&policy.hosts["three"], op))
            .collect();
        assert_eq!(three.len(), INSPECT_OPS.len());
        assert!(three.iter().all(|op| INSPECT_OPS.contains(op)));
        // Host "one": everything in the catalog is visible.
        assert!(ops.iter().all(|op| visible(&policy.hosts["one"], op)));
    }

    #[test]
    fn permit_matrix_matches_expected() {
        let policy = fixture_policy();
        let one = &policy.hosts["one"];
        // start_thread denied across hosts / wrong target (matrix).
        assert!(!permit(
            &policy.hosts["two"],
            "start_thread",
            &json!({"agentId": "a"})
        ));
        assert!(!permit(
            &policy.hosts["three"],
            "start_thread",
            &json!({"agentId": "a"})
        ));
        assert!(!permit(one, "start_thread", &json!({"agentId": "other"})));
        assert!(permit(one, "start_thread", &json!({"agentId": "a"})));
        // Inspect op denied without inspect, allowed with it.
        assert!(!permit(&policy.hosts["two"], "list_attention", &json!({})));
        assert!(permit(&policy.hosts["three"], "list_attention", &json!({})));
        // Unknown op never permitted.
        assert!(!permit(one, "arbitrary_request", &json!({})));
        // Denial set on host "one".
        for (op, args) in [
            ("control_channel_task", json!({"channelId": "other"})),
            ("create_channel", json!({"members": ["a", "b"]})),
            ("create_agent", json!({"name": "Other"})),
            ("start_workflow", json!({"workflowId": "other"})),
            (
                "update_routine",
                json!({"agentId": "a", "channelId": "room"}),
            ),
            ("delete_routine", json!({"agentId": "other"})),
            ("set_channel_archived", json!({"channelId": "other"})),
            ("broadcast_channel_message", json!({"channelId": "other"})),
        ] {
            assert!(!permit(one, op, &args), "{op} {args}");
        }
        // Positive counterparts.
        assert!(permit(
            one,
            "broadcast_channel_message",
            &json!({"channelId": "room"})
        ));
        assert!(permit(one, "create_agent", &json!({"name": "New"})));
        assert!(permit(one, "create_channel", &json!({"members": ["a"]})));
        assert!(permit(
            one,
            "start_workflow",
            &json!({"workflowId": "flow"})
        ));
        assert!(permit(one, "update_routine", &json!({"agentId": "a"})));
        assert!(permit(one, "update_routine", &json!({"channelId": "room"})));
        // update_channel member changes are governed by the channel
        // grant alone; members are not allowlist-checked.
        assert!(permit(
            one,
            "update_channel",
            &json!({"channelId": "room", "changes": {"members": ["other"]}})
        ));
        // respond_to_approval needs BOTH its "decisions" map grant and the
        // separate "approvals" grant.
        assert!(permit(one, "respond_to_approval", &json!({"agentId": "a"})));
        // Clearing the legacy send_to / channel_send_to allowlists
        // changes NO permit outcome — writes stand or fall by the
        // operations grants alone.
        let mut unlisted = one.clone();
        unlisted.send_to.clear();
        unlisted.channel_send_to.clear();
        for op in OPERATIONS_TOOLS
            .iter()
            .map(|t| t.strip_prefix("openbot.").unwrap())
        {
            for args in [
                json!({"agentId": "a", "changes": {}}),
                json!({"channelId": "room", "changes": {}}),
                json!({"agentId": "a", "channelId": "room", "changes": {}}),
            ] {
                assert_eq!(
                    permit(one, op, &args),
                    permit(&unlisted, op, &args),
                    "{op} {args}"
                );
            }
        }
        assert!(permit(&unlisted, "start_thread", &json!({"agentId": "a"})));
        assert!(permit(
            &unlisted,
            "broadcast_channel_message",
            &json!({"channelId": "room"})
        ));
    }

    #[test]
    fn require_grant_annotates_and_refuses_like_policy() {
        let policy = fixture_policy();
        let one = &policy.hosts["one"];
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        // Broadcast: approvedMembers injected sorted, write=true set.
        let mut query = json!({"op": "broadcast_channel_message", "channelId": "room",
                               "clientMessageId": uuid, "text": "Question"});
        require_grant(one, &mut query).unwrap();
        assert_eq!(query["approvedMembers"], json!(["a"]));
        assert_eq!(query["write"], json!(true));
        // Non-canonical (uppercase) UUID refused.
        let mut query = json!({"op": "start_thread", "agentId": "a",
                               "clientMessageId": uuid.to_uppercase(), "text": "work"});
        let err = require_grant(one, &mut query).unwrap_err();
        assert!(err.to_string().contains("canonical request UUID"), "{err}");
        // Denied op refused with the policy message.
        let mut query = json!({"op": "start_thread", "agentId": "other",
                               "clientMessageId": uuid, "text": "work"});
        let err = require_grant(one, &mut query).unwrap_err();
        assert!(err.to_string().contains("Operation denied"), "{err}");
        // Read ops need no clientMessageId and get no write flag.
        let mut query = json!({"op": "list_attention"});
        require_grant(one, &mut query).unwrap();
        assert!(query.get("write").is_none());
    }

    #[test]
    fn prepare_query_core_gate_matches_bridge_run_except_issue_1() {
        let policy = fixture_policy();
        // Unpinned host refuses before anything else.
        let err = prepare_query(&policy, "agents", Some("ghost"), json!({})).unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        // Unknown core op.
        let err = prepare_query(&policy, "arbitrary_request", Some("one"), json!({})).unwrap_err();
        assert!(err.to_string().contains("Unknown operation"), "{err}");
        // Pinned agents call carries pin + fingerprint, no write flag.
        let query = prepare_query(&policy, "agents", Some("one"), json!({})).unwrap();
        assert_eq!(query["fingerprint"], json!("d".repeat(64)));
        assert_eq!(query["hostId"], json!("one"));
        assert!(query.get("write").is_none());
        // send: no per-agent allowlist — any agent on the
        // pinned host is sendable, listed or not; only a missing
        // target or an empty message is refused.
        let query = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"agentId": "other", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        let query = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"agentId": "a", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        let err = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"agentId": "a", "text": "  ", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("non-empty message"), "{err}");
        let err = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"text": "hi", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("needs an agent"), "{err}");
        // channel_send: @everyone redirects to the broadcast tool.
        let err = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "room", "text": " @Everyone Hello", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("broadcast_channel_message"),
            "{err}"
        );
        // channel_send: no per-room allowlist either.
        let query = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "other", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        let query = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "room", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        let err = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "room", "text": "", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("non-empty message"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn private_file_discipline_matches_expected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(&path, " {} ").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_file(&path).unwrap(), "{}");
        std::fs::remove_dir_all(&dir).ok();
    }

    struct StubTransport {
        calls: std::sync::Mutex<Vec<Value>>,
        channels_result: Value,
    }

    impl HostTransport for StubTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                let op = query
                    .get("op")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                self.calls.lock().unwrap().push(query);
                if op == "channels" {
                    return Ok(self.channels_result.clone());
                }
                Ok(json!({"agents": [{"id": "a", "name": "Agent"}]}))
            })
        }
    }

    #[tokio::test]
    async fn module_read_tools_carry_pin_token_and_enrichment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-mod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let session = dir.join("session");
        std::fs::write(&session, "fixture-secret").unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        let stub = std::sync::Arc::new(StubTransport {
            calls: std::sync::Mutex::new(Vec::new()),
            channels_result: json!({"channels": [
                {"id": "room", "archived": false},
                {"id": "other", "archived": false},
                {"id": "room", "archived": true},
            ]}),
        });
        let module = OpenBotModule {
            transport: Some(stub.clone() as std::sync::Arc<dyn HostTransport>),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.clone()),
            policy: Some(fixture_policy()),
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            peer_binary: None,
            endpoints: None,
            policy_db: None,
            watch: WatchSupervisor::default(),
            change_sink: None,
        };
        // list_agents: pinned query carries fingerprint + token.
        let result = module.list_agents("one").await.unwrap();
        assert_eq!(result["agents"][0]["id"], json!("a"));
        {
            let calls = stub.calls.lock().unwrap();
            let query = &calls[0];
            assert_eq!(query["op"], json!("agents"));
            assert_eq!(query["fingerprint"], json!("d".repeat(64)));
            assert_eq!(query["token"], json!("fixture-secret"));
        }
        // Unpinned host refuses with zero additional transport calls.
        let before = stub.calls.lock().unwrap().len();
        let err = module.list_agents("ghost").await.unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        assert_eq!(stub.calls.lock().unwrap().len(), before);
        // list_channels: canPost for every unarchived room — there is
        // no per-room send allowlist; archived rooms
        // still cannot be posted to.
        let result = module.list_channels("one", false).await.unwrap();
        let channels = result["channels"].as_array().unwrap();
        assert_eq!(channels[0]["canPost"], json!(true));
        assert_eq!(channels[1]["canPost"], json!(true));
        assert_eq!(channels[2]["canPost"], json!(false));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- Phase 2: receipts/dedup, send wiring, channel feed ----

    #[test]
    fn python_json_dumps_matches_canonical_form() {
        // {"b": 1, "a": [true, null, "x"]} with sorted keys
        assert_eq!(
            python_json_dumps(&json!({"b": 1, "a": [true, null, "x"]})),
            "{\"a\": [true, null, \"x\"], \"b\": 1}"
        );
        // ensure_ascii: accented + astral chars become \uXXXX (surrogate pair).
        assert_eq!(
            python_json_dumps(&json!({"t": "café 😀"})),
            "{\"t\": \"caf\\u00e9 \\ud83d\\ude00\"}"
        );
        assert_eq!(
            python_json_dumps(&json!({"t": "a\"b\\c\nd"})),
            "{\"t\": \"a\\\"b\\\\c\\nd\"}"
        );
        // Digest binds inputs: same query, same digest; different text differs.
        let q = json!({"op": "send", "text": "Check"});
        assert_eq!(send_digest(&q), send_digest(&q.clone()));
        assert_ne!(
            send_digest(&q),
            send_digest(&json!({"op": "send", "text": "Other"}))
        );
    }

    #[test]
    fn scrub_receipt_matches_operations_receipt() {
        let query = json!({"op": "start_thread", "agentId": "a",
                           "clientMessageId": "123e4567-e89b-42d3-a456-426614174000"});
        let result = json!({"accepted": true, "operation": "start_thread",
                            "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                            "agentId": "a", "taskId": "t1", "prompt": "never stored"});
        assert_eq!(
            scrub_receipt(&query, &result).unwrap(),
            json!({"operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Not accepted / wrong op / wrong target / missing new id / bad id.
        for bad in [
            json!({"accepted": false, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "taskId": "t1"}),
            json!({"accepted": true, "operation": "other",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "taskId": "t1"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "agentId": "other", "taskId": "t1"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "agentId": "a"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "agentId": "a", "taskId": "x".repeat(129)}),
        ] {
            assert!(scrub_receipt(&query, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn store_open_creates_missing_state_dir() {
        // Regression: a deployment configured the
        // openbot module dark because /data/openbot did not exist on
        // the host bind and open() never created it.
        let dir = std::env::temp_dir()
            .join(format!("openbot-store-mkdir-{}", std::process::id()))
            .join("openbot");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        let store = OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap();
        assert!(matches!(
            store.reserve("k1", "d1").unwrap(),
            ReserveOutcome::Fresh
        ));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn receipt_store_replay_conflict_uncertain_across_reopen() {
        let dir = std::env::temp_dir().join(format!("openbot-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipts.sqlite");
        let _ = std::fs::remove_file(&path);
        {
            let store = OpenBotStore::open(&path).unwrap();
            assert!(matches!(
                store.reserve("k1", "d1").unwrap(),
                ReserveOutcome::Fresh
            ));
            // Reserved, never completed: uncertain on re-reserve.
            assert!(matches!(
                store.reserve("k1", "d1").unwrap(),
                ReserveOutcome::Uncertain
            ));
            store.complete("k1", &json!({"messageId": "m"})).unwrap();
        }
        // "Restart": a fresh store on the same file replays + conflicts
        // exactly as before the restart.
        let store = OpenBotStore::open(&path).unwrap();
        match store.reserve("k1", "d1").unwrap() {
            ReserveOutcome::Replay(v) => assert_eq!(v, json!({"messageId": "m"})),
            other => panic!("expected replay, got {other:?}"),
        }
        assert!(matches!(
            store.reserve("k1", "d2").unwrap(),
            ReserveOutcome::Conflict
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    type Responder = Box<dyn Fn(&Value) -> Result<Value, OpenBotError> + Send + Sync>;

    struct ScriptedTransport {
        calls: std::sync::Mutex<Vec<Value>>,
        responder: Responder,
    }

    impl HostTransport for ScriptedTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.calls.lock().unwrap().push(query.clone());
                (self.responder)(&query)
            })
        }
    }

    fn receipt_test_module(
        dir: &std::path::Path,
        responder: impl Fn(&Value) -> Result<Value, OpenBotError> + Send + Sync + 'static,
    ) -> (OpenBotModule, std::sync::Arc<ScriptedTransport>) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let session = dir.join("session");
        std::fs::write(&session, "fixture-secret").unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        let scripted = std::sync::Arc::new(ScriptedTransport {
            calls: std::sync::Mutex::new(Vec::new()),
            responder: Box::new(responder),
        });
        let module = OpenBotModule {
            transport: Some(scripted.clone() as std::sync::Arc<dyn HostTransport>),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.to_path_buf()),
            policy: Some(fixture_policy()),
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            peer_binary: None,
            endpoints: None,
            policy_db: None,
            watch: WatchSupervisor::default(),
            change_sink: None,
        };
        (module, scripted)
    }

    #[tokio::test]
    async fn send_receipts_flow_matches_expected() {
        let dir = std::env::temp_dir().join(format!("openbot-send-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        let (module, scripted) = receipt_test_module(&dir, |query| {
            Ok(json!({
                "messageId": "sent",
                "clientMessageId": query["clientMessageId"],
                "deliveries": [],
            }))
        });
        // First send delivers; the query the peer saw carried the token,
        // the stored digest never does (proven by replay below).
        let first = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap();
        assert_eq!(first["messageId"], json!("sent"));
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        assert_eq!(
            scripted.calls.lock().unwrap()[0]["token"],
            json!("fixture-secret")
        );
        // Replay: same UUID + inputs returns the stored receipt, no I/O.
        let replay = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap();
        assert_eq!(replay, first);
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Same UUID, different text: bound to a different send.
        let err = module
            .send_message("one", "a", uuid, "different", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("different send"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Nothing sensitive on disk: no token, no message body.
        let db = std::fs::read(dir.join("receipts.sqlite")).unwrap();
        assert!(!db.windows(14).any(|w| w == b"fixture-secret"));
        assert!(!db.windows(5).any(|w| w == b"Check"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn uncertain_send_is_never_automatically_repeated() {
        let dir = std::env::temp_dir().join(format!("openbot-unc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174001";
        let (module, scripted) = receipt_test_module(&dir, |_| {
            Err(OpenBotError::Unavailable("private upstream details".into()))
        });
        for _ in 0..2 {
            let err = module
                .send_message("one", "a", uuid, "Check", None)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), "uncertain");
            assert!(err.to_string().contains("Delivery uncertain"), "{err}");
            assert!(!err.to_string().contains("private"), "{err}");
        }
        // One transport attempt total; the retry hit the reservation.
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn refusal_keeps_reservation_and_write_receipts_are_scrubbed() {
        let dir = std::env::temp_dir().join(format!("openbot-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174002";
        let (module, scripted) = receipt_test_module(&dir, |query| {
            if query["op"] == json!("send") {
                return Err(OpenBotError::Refused(
                    "The pinned peer did not negotiate the required capability.".into(),
                ));
            }
            Ok(json!({
                "accepted": true, "operation": "start_thread",
                "clientMessageId": query["clientMessageId"],
                "agentId": "a", "taskId": "t1", "prompt": "never stored",
            }))
        });
        // Peer refusal surfaces as-is, reservation kept: a retry with
        // the same UUID + inputs is uncertain, never re-sent.
        let err = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "refused");
        let err = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "uncertain");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Operation write through the same path: receipt is scrubbed
        // to identifiers + accepted state (operations.receipt).
        let uuid2 = "123e4567-e89b-42d3-a456-426614174003";
        let receipt = module
            .run_receipted(
                "start_thread",
                Some("one"),
                json!({"agentId": "a", "clientMessageId": uuid2, "text": "work"}),
            )
            .await
            .unwrap();
        assert_eq!(
            receipt,
            json!({"operation": "start_thread", "clientMessageId": uuid2,
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Channel send acceptance shape is enforced (fresh store).
        let uuid3 = "123e4567-e89b-42d3-a456-426614174004";
        let dir2 = std::env::temp_dir().join(format!("openbot-chan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let (module2, scripted2) = receipt_test_module(&dir2, |query| {
            Ok(json!({"accepted": true, "channelId": "other",
                      "clientMessageId": query["clientMessageId"]}))
        });
        let err = module2
            .send_channel_message("one", "room", uuid3, "hi", None, None, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "uncertain");
        assert_eq!(scripted2.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    fn room(id: &str, signature: &str, archived: bool, status: Option<&str>) -> Value {
        let mut room = json!({
            "id": id, "signature": signature, "archived": archived,
            "name": format!("Room {id}"), "revision": 3, "activeTasks": 2,
            "lastAt": "2026-12-17T00:00:00Z",
        });
        if let Some(status) = status {
            room["status"] = json!(status);
        }
        room
    }

    #[test]
    fn channel_feed_record_and_read_matches_expected() {
        let dir = std::env::temp_dir().join(format!("openbot-feed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (module, _scripted) = receipt_test_module(&dir, |_| Ok(json!({})));
        let sig = |n: u8| format!("{:064x}", n);
        // Baseline snapshot: no changes, host status connected.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(1), false, None)], "trigger": "sync"}),
            )
            .unwrap();
        assert!(changes.is_empty());
        let read = module.read_channel_events(0, 40).unwrap();
        assert_eq!(read["events"], json!([]));
        assert_eq!(read["hosts"][0]["state"], json!("connected"));
        assert_eq!(read["latestEventId"], json!(0));
        // Signature change -> changed; new room -> added; archived
        // room with new signature -> archived.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [
                    room("room", &sig(2), false, None),
                    room("new", &sig(1), false, None),
                ], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["kind"], json!("changed"));
        assert_eq!(changes[0]["channelId"], json!("room"));
        assert_eq!(changes[1]["kind"], json!("added"));
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(3), true, None)], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes[0]["kind"], json!("archived"));
        // Streaming rooms do not settle their signature: no change now,
        // and the same signature records once the stream settles.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("new", &sig(9), false, Some("streaming"))],
                        "trigger": "event"}),
            )
            .unwrap();
        assert!(changes.is_empty());
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("new", &sig(9), false, None)], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes.len(), 1);
        // Read paging: limit, more, nextCursor.
        let page = module.read_channel_events(0, 2).unwrap();
        assert_eq!(page["events"].as_array().unwrap().len(), 2);
        assert_eq!(page["more"], json!(true));
        let cursor = page["nextCursor"].as_i64().unwrap();
        let rest = module.read_channel_events(cursor, 40).unwrap();
        assert_eq!(rest["events"].as_array().unwrap().len(), 2);
        assert_eq!(rest["more"], json!(false));
        assert_eq!(rest["gap"], json!(false));
        // Invalid packets refuse before any mutation.
        assert!(
            module
                .ingest_snapshot("one", &json!({"rooms": [], "trigger": "bogus"}))
                .unwrap_err()
                .to_string()
                .contains("Invalid snapshot")
        );
        assert!(
            module
                .ingest_snapshot(
                    "one",
                    &json!({"rooms": [room("room", "nothex", false, None)], "trigger": "sync"})
                )
                .unwrap_err()
                .to_string()
                .contains("Invalid channel")
        );
        let err = module
            .ingest_snapshot("ghost", &json!({"rooms": [], "trigger": "sync"}))
            .unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn channel_feed_accepts_production_shaped_snapshot() {
        // The packets below are built exactly the way the real
        // peer's observer builds them (channels.mjs): signatures
        // from the peer's own digest recipe (see `peer_room`),
        // null status/lastAt for channels with no last message, an
        // archived channel, and a streaming channel that settles in
        // a later packet. The pre-existing fixtures used invented
        // signatures and string-only status/lastAt — this test pins
        // the validator to the shape real hosts actually send.
        let dir = std::env::temp_dir().join(format!("openbot-feed2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (module, _scripted) = receipt_test_module(&dir, |_| Ok(json!({})));
        let msg = json!({"status": "completed", "at": "2026-12-18T06:53:00Z"});
        let baseline = json!({"trigger": "sync", "rooms": [
            peer_room("general", 4, false, 2, 3, msg.clone()),
            peer_room("quiet", 1, false, 0, 0, Value::Null),
            peer_room("old", 7, true, 0, 0, Value::Null),
            peer_room("live", 2, false, 1, 1,
                      json!({"status": "streaming", "at": "2026-12-18T06:53:01Z"})),
        ]});
        let changes = module.ingest_snapshot("one", &baseline).unwrap();
        assert!(changes.is_empty());
        let read = module.read_channel_events(0, 40).unwrap();
        assert_eq!(read["hosts"][0]["state"], json!("connected"));
        assert_eq!(read["hosts"][0]["channels"], json!(4));
        assert_eq!(read["hosts"][0]["activeChannels"], json!(3));
        // A later event packet: general's revision moves (changed)
        // and live settles out of streaming under a new signature
        // (added — its streaming signature never settled).
        let update = json!({"trigger": "event", "rooms": [
            peer_room("general", 5, false, 2, 3, msg.clone()),
            peer_room("quiet", 1, false, 0, 0, Value::Null),
            peer_room("old", 7, true, 0, 0, Value::Null),
            peer_room("live", 3, false, 0, 1,
                      json!({"status": "completed", "at": "2026-12-18T06:53:02Z"})),
        ]});
        let changes = module.ingest_snapshot("one", &update).unwrap();
        let kinds: Vec<&str> = changes
            .iter()
            .map(|c| c["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["changed", "added"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn channel_feed_gap_detects_trimmed_history() {
        let dir = std::env::temp_dir().join(format!("openbot-gap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (module, _scripted) = receipt_test_module(&dir, |_| Ok(json!({})));
        let sig = |n: u8| format!("{:064x}", n);
        module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(1), false, None)], "trigger": "sync"}),
            )
            .unwrap();
        for n in 2..6u8 {
            module
                .ingest_snapshot(
                    "one",
                    &json!({"rooms": [room("room", &sig(n), false, None)], "trigger": "event"}),
                )
                .unwrap();
        }
        // Simulate retention trimming the first two change rows.
        let conn = rusqlite::Connection::open(dir.join("receipts.sqlite")).unwrap();
        conn.execute("DELETE FROM changes WHERE id <= 2", [])
            .unwrap();
        drop(conn);
        let read = module.read_channel_events(0, 40).unwrap();
        assert_eq!(read["gap"], json!(true));
        assert_eq!(read["events"].as_array().unwrap().len(), 2);
        // A reader already past the floor sees no gap.
        let read = module.read_channel_events(3, 40).unwrap();
        assert_eq!(read["gap"], json!(false));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- Phase 3: operations tools ----
    // Set sizes, validators, owner mapping and the receipt cases,
    // at the module layer.

    const TEST_UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

    #[test]
    fn operation_catalog_counts_match_expected_sets() {
        // operations.TOOLS = READS (22) | WRITES (26) = 48. (An earlier spec
        // said 47; the registered list counts 48.)
        assert_eq!(OPERATIONS_TOOLS.len(), 48);
        let reads = OPERATIONS_TOOLS
            .iter()
            .filter(|t| is_read_op(t.strip_prefix("openbot.").unwrap()))
            .count();
        let writes = OPERATIONS_TOOLS
            .iter()
            .filter(|t| is_write_op(t.strip_prefix("openbot.").unwrap()))
            .count();
        assert_eq!((reads, writes), (22, 26));
    }

    fn routine_args(schedule: Value) -> Value {
        json!({
            "ownerKind": "agent", "ownerId": "a", "clientMessageId": TEST_UUID,
            "changes": {
                "name": "R", "instruction": "Do the check",
                "timezone": "America/Mexico_City", "schedule": schedule,
            },
        })
    }

    #[test]
    fn schedule_validation_matches_expected() {
        // Good set from test_tools_and_schedules.
        for schedule in [
            json!({"kind": "hourly", "minute": 10}),
            json!({"kind": "daily", "time": "09:40"}),
            json!({"kind": "weekly", "weekday": 0, "time": "07:00"}),
            json!({"kind": "monthly", "day": 31, "time": "02:10"}),
            json!({"kind": "interval", "amount": 3, "unit": "minutes",
                   "anchorAt": "2026-12-15T12:00:00Z"}),
            json!({"kind": "once", "date": "2027-01-01", "time": "00:00"}),
            json!({"kind": "custom", "expression": "0 5 * * *"}),
            json!({"kind": "advanced", "months": [1, 2],
                   "days": {"kind": "days-of-week", "days": [0, 2]},
                   "time": {"kind": "every", "amount": 1, "unit": "hours"}}),
        ] {
            assert!(
                validate_operation_args("create_routine", routine_args(schedule.clone())).is_ok(),
                "{schedule}"
            );
        }
        // Bad set.
        for schedule in [
            json!({"kind": "interval", "amount": 1, "unit": "minutes",
                   "anchorAt": "2026-12-15T12:00:00Z"}),
            json!({"kind": "daily", "time": "24:00"}),
            json!({"kind": "once", "time": "12:00", "date": "2026-02-29"}),
            json!({"kind": "hourly", "minute": 1, "checkScript": "not-allowed"}),
        ] {
            assert!(
                validate_operation_args("create_routine", routine_args(schedule.clone())).is_err(),
                "{schedule}"
            );
        }
        // Bad IANA zone.
        let mut args = routine_args(json!({"kind": "hourly", "minute": 1}));
        args["changes"]["timezone"] = json!("Wrong/Zone");
        let err = validate_operation_args("create_routine", args).unwrap_err();
        assert!(err.to_string().contains("Use an IANA time zone"), "{err}");
        // Interval floor message, verbatim.
        let err = validate_operation_args(
            "create_routine",
            routine_args(json!({"kind": "interval", "amount": 2, "unit": "minutes",
                                "anchorAt": "2026-12-15T12:00:00Z"})),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("The minimum interval is three minutes"),
            "{err}"
        );
    }

    #[test]
    fn patch_and_pairing_validation_matches_expected() {
        // ProfilePatch(provider="x") and ProfilePatch(access="full")
        // and RoutinePatch() all raise.
        let profile = |changes: Value| {
            validate_operation_args(
                "update_agent_profile",
                json!({"agentId": "a", "clientMessageId": TEST_UUID,
                       "reviewDigest": "a".repeat(64), "changes": changes}),
            )
        };
        let err = profile(json!({"provider": "x"})).unwrap_err();
        assert!(
            err.to_string().contains("Specify both provider and model"),
            "{err}"
        );
        assert!(profile(json!({"access": "full"})).is_err());
        assert!(profile(json!({"provider": "x", "model": "m"})).is_ok());
        let err = validate_operation_args(
            "update_routine",
            json!({"ownerKind": "agent", "ownerId": "a", "routineId": "r",
                   "clientMessageId": TEST_UUID, "reviewDigest": "a".repeat(64),
                   "changes": {}}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Supply at least one change"),
            "{err}"
        );
        // create_agent provider/model pairing, same message.
        let err = validate_operation_args(
            "create_agent",
            json!({"clientMessageId": TEST_UUID, "name": "New", "description": "",
                   "initialMessage": "hi", "provider": "x", "model": null}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Specify both provider and model"),
            "{err}"
        );
    }

    #[test]
    fn operation_validators_match_expected_rules() {
        // answer_question: duplicate question ids and the total cap.
        let answer = |answers: Value| {
            validate_operation_args(
                "answer_question",
                json!({"agentId": "a", "pendingId": 8, "clientMessageId": TEST_UUID,
                       "reviewDigest": "a".repeat(64), "answers": answers}),
            )
        };
        let ok = answer(json!([{"question_id": "q", "choices": ["fixture-answer"]}])).unwrap();
        assert_eq!(ok["answers"], json!({"q": ["fixture-answer"]}));
        let err = answer(json!([
            {"question_id": "q", "choices": ["one"]},
            {"question_id": "q", "choices": ["two"]},
        ]))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Duplicate question or answers too long"),
            "{err}"
        );
        // control_queued_message field/action pairing.
        let queued = |extra: Value| {
            let mut base = json!({"agentId": "a", "deliveryId": "d",
                                  "clientMessageId": TEST_UUID, "action": "cancel",
                                  "text": null, "expectedTurnId": null});
            base.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            validate_operation_args("control_queued_message", base)
        };
        assert!(queued(json!({})).is_ok());
        assert!(queued(json!({"action": "steer", "expectedTurnId": "t"})).is_ok());
        let err = queued(json!({"action": "steer"})).unwrap_err();
        assert!(
            err.to_string()
                .contains("Supply only the fields for the selected queue action"),
            "{err}"
        );
        assert!(queued(json!({"action": "update"})).is_err());
        // reorder_queue duplicates.
        let err = validate_operation_args(
            "reorder_queue",
            json!({"agentId": "a", "clientMessageId": TEST_UUID,
                   "deliveryIds": ["d1", "d1"]}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Duplicate delivery IDs"), "{err}");
        // control_channel_task recipient rule.
        let err = validate_operation_args(
            "control_channel_task",
            json!({"channelId": "room", "taskId": "t", "clientMessageId": TEST_UUID,
                   "expectedRevision": 2, "action": "reassign",
                   "recipientAgentId": null, "beforeSequence": null}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Specify a recipient only for reassignment"),
            "{err}"
        );
        // create_channel lead/membership rule.
        let err = validate_operation_args(
            "create_channel",
            json!({"clientMessageId": TEST_UUID, "name": "N", "title": "T",
                   "instructions": "", "members": ["a", "b"], "leadAgentId": "c"}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Expected distinct members including the lead"),
            "{err}"
        );
        // Channel routines cannot set runIn (create + update).
        let err = validate_operation_args(
            "create_routine",
            json!({"ownerKind": "channel", "ownerId": "room",
                   "clientMessageId": TEST_UUID,
                   "changes": {"name": "R", "instruction": "Do it",
                               "timezone": "America/Mexico_City",
                               "schedule": {"kind": "daily", "time": "09:00"},
                               "runIn": "chat"}}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Channel routines cannot set runIn"),
            "{err}"
        );
        // read_message_page: a task page needs its message ID cursor.
        let err = validate_operation_args(
            "read_message_page",
            json!({"agentId": "a", "taskId": "t", "before": null, "limit": 25}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Supply a task message ID from read_messages"),
            "{err}"
        );
        // Broadcast text bound is 7990 after stripping (field type).
        let broadcast = |text: String| {
            validate_operation_args(
                "broadcast_channel_message",
                json!({"channelId": "room", "clientMessageId": TEST_UUID,
                       "expectedRevision": 2, "text": text}),
            )
        };
        assert!(broadcast("x".repeat(7990)).is_ok());
        assert!(broadcast("x".repeat(7991)).is_err());
        // UUID canonicalisation (change() sends str(UUID)): braces and
        // upper case normalise; garbage refuses before any gate.
        let out = validate_operation_args(
            "start_thread",
            json!({"agentId": "a", "clientMessageId": "{123E4567-E89B-42D3-A456-426614174000}",
                   "text": "work"}),
        )
        .unwrap();
        assert_eq!(out["clientMessageId"], json!(TEST_UUID));
        assert!(
            validate_operation_args(
                "start_thread",
                json!({"agentId": "a", "clientMessageId": "not-a-uuid", "text": "work"}),
            )
            .is_err()
        );
    }

    #[test]
    fn operation_registration_visibility_matches_expected() {
        // operations.register: nothing registers without a granting
        // host; inspect-only hosts register exactly the INSPECT set.
        let policy = fixture_policy();
        assert!(!any_host_visible(None, "list_attention"));
        assert!(any_host_visible(Some(&policy), "list_attention"));
        let two = Policy::from_json(
            &json!({"hosts": {"two": {
                "fingerprint": "d".repeat(64), "send_to": ["a"],
                "channel_send_to": ["room"], "operations": {},
            }}})
            .to_string(),
        )
        .unwrap();
        assert!(
            OPERATIONS_TOOLS
                .iter()
                .all(|t| !any_host_visible(Some(&two), t.strip_prefix("openbot.").unwrap()))
        );
        let three = &policy.hosts["three"];
        assert!(INSPECT_OPS.iter().all(|op| visible(three, op)));
        assert!(!visible(three, "start_thread"));
    }

    #[tokio::test]
    async fn operation_reads_carry_query_shapes_and_enrichment() {
        let dir = std::env::temp_dir().join(format!("openbot-ops-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (module, scripted) = receipt_test_module(&dir, |_| Ok(json!({"version": "1"})));
        // list_routines keeps ownerKind/ownerId (tool arguments).
        module
            .run_operation(
                None,
                "list_routines",
                "one",
                json!({"ownerKind": "channel", "ownerId": null, "offset": 0, "limit": 5}),
            )
            .await
            .unwrap();
        {
            let calls = scripted.calls.lock().unwrap();
            let query = calls.last().unwrap();
            assert_eq!(query["ownerKind"], json!("channel"));
            assert_eq!(query["op"], json!("list_routines"));
        }
        // read_routine maps the owner to agentId and drops ownerKind.
        module
            .run_operation(
                None,
                "read_routine",
                "one",
                json!({"ownerKind": "agent", "ownerId": "a", "routineId": "r", "offset": 0}),
            )
            .await
            .unwrap();
        {
            let calls = scripted.calls.lock().unwrap();
            let query = calls.last().unwrap();
            assert_eq!(query["agentId"], json!("a"));
            assert!(query.get("ownerKind").is_none());
        }
        // get_host_status enrichment: inspect-only host sees exactly
        // the INSPECT set in policyTools; the full host sees all 48.
        let three = module
            .run_operation(None, "get_host_status", "three", json!({}))
            .await
            .unwrap();
        let tools = three["policyTools"].as_array().unwrap();
        assert_eq!(tools.len(), INSPECT_OPS.len());
        assert!(
            tools
                .iter()
                .all(|t| { INSPECT_OPS.contains(&t.as_str().unwrap_or_default()) })
        );
        let one = module
            .run_operation(None, "get_host_status", "one", json!({}))
            .await
            .unwrap();
        assert_eq!(one["policyTools"].as_array().unwrap().len(), 48);
        // Denied read: policy gate fires, transport untouched.
        let before = scripted.calls.lock().unwrap().len();
        let err = module
            .run_operation(
                None,
                "list_attention",
                "two",
                json!({"agentId": null, "kind": null, "offset": 0, "limit": 30}),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Operation denied"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), before);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn operation_writes_are_receipted_scrubbed_and_never_retried() {
        let dir = std::env::temp_dir().join(format!("openbot-opw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Fake peer: echoes Id fields + acceptance, plus a
        // confidential payload the receipt must scrub.
        let (module, scripted) = receipt_test_module(&dir, |query| {
            let mut result = json!({
                "accepted": true,
                "operation": query["op"],
                "payload": "fixture-confidential",
            });
            for (key, value) in query.as_object().unwrap() {
                if key.ends_with("Id") {
                    result[key] = value.clone();
                }
            }
            if query["op"] == json!("start_thread") {
                result["taskId"] = json!("t1");
            }
            Ok(result)
        });
        let args = json!({"agentId": "a", "clientMessageId": TEST_UUID, "text": "work"});
        let receipt = module
            .run_operation(None, "start_thread", "one", args.clone())
            .await
            .unwrap();
        assert_eq!(
            receipt,
            json!({"operation": "start_thread", "clientMessageId": TEST_UUID,
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Replay returns the stored receipt with no second peer call.
        let replay = module
            .run_operation(None, "start_thread", "one", args.clone())
            .await
            .unwrap();
        assert_eq!(replay, receipt);
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Same UUID, different inputs: conflict, still no new call.
        let err = module
            .run_operation(
                None,
                "start_thread",
                "one",
                json!({"agentId": "a", "clientMessageId": TEST_UUID, "text": "other"}),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already bound"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();

        // Wrong-target write (a wrong-target or uncertain write is
        // never retried):
        // uncertain on the first call and on the retry, one peer call.
        let dir2 = std::env::temp_dir().join(format!("openbot-opw2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let (module2, scripted2) = receipt_test_module(&dir2, |query| {
            Ok(json!({
                "accepted": true,
                "operation": query["op"],
                "clientMessageId": query["clientMessageId"],
                "agentId": "other",
            }))
        });
        let args = json!({"agentId": "a", "pendingId": 7, "clientMessageId": TEST_UUID,
                          "reviewDigest": "a".repeat(64), "decision": "accept"});
        for _ in 0..2 {
            let err = module2
                .run_operation(None, "respond_to_approval", "one", args.clone())
                .await
                .unwrap_err();
            assert!(err.to_string().contains("uncertain"), "{err}");
        }
        assert_eq!(scripted2.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir2).ok();
    }

    /// A watch job is started from the pins at server start and keeps its
    /// own fingerprint, but it carries no authority: every call is gated by
    /// the database policy first. Revoking a grant, or unpinning the host,
    /// refuses the very next call while the job is still running.
    #[tokio::test]
    async fn revoking_or_unpinning_refuses_the_next_call_while_the_watch_runs() {
        let dir = std::env::temp_dir().join(format!("openbot-watch-revoke-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fallback = std::sync::Arc::new(FallbackTransport {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let mut module = watch_test_module_with(
            &dir,
            Policy::default(),
            fallback.clone() as std::sync::Arc<dyn HostTransport>,
        );
        let db = std::sync::Arc::new(crate::db::Db::open_memory().unwrap());
        ensure_policy_schema(&db).unwrap();
        set_host(&db, "admin", "one", Some(&"d".repeat(64))).unwrap();
        module.policy = None;
        module.policy_db = Some(db.clone());
        let (connector, peers, _lines) = duplex_connector();
        module.start_watch_with(
            connector,
            std::sync::Arc::new(|| Ok("fixture-session".to_string())),
            fast_watch_config(),
        );
        assert!(module.watch.is_running());
        wait_until(|| !peers.lock().unwrap().is_empty(), "watch connection").await;

        let args = json!({"agentId": null, "kind": null, "offset": 0, "limit": 30});
        async fn call(
            module: &OpenBotModule,
            client: &str,
            args: &Value,
        ) -> Result<Value, OpenBotError> {
            module
                .run_operation(Some(client), "list_attention", "one", args.clone())
                .await
        }
        // Pinned but never granted: default deny, nothing sent.
        let err = call(&module, "client-a", &args).await.unwrap_err();
        assert!(matches!(err, OpenBotError::Refused(_)), "{err}");
        assert!(fallback.calls.lock().unwrap().is_empty());

        set_grant(
            &db,
            "admin",
            "one",
            "client-a",
            Some(&json!({"inspect": true})),
        )
        .unwrap();
        call(&module, "client-a", &args).await.unwrap();
        assert_eq!(fallback.calls.lock().unwrap().len(), 1);
        // Another client is not affected by client-a's grant.
        assert!(call(&module, "client-b", &args).await.is_err());

        set_grant(&db, "admin", "one", "client-a", None).unwrap();
        assert!(call(&module, "client-a", &args).await.is_err());
        assert_eq!(fallback.calls.lock().unwrap().len(), 1);

        // Unpinned: even a '*' grant written earlier is gone with the host.
        set_grant(&db, "admin", "one", "*", Some(&json!({"inspect": true}))).unwrap();
        call(&module, "client-b", &args).await.unwrap();
        set_host(&db, "admin", "one", None).unwrap();
        let err = call(&module, "client-b", &args).await.unwrap_err();
        assert!(err.to_string().contains("not pinned"), "{err}");
        assert_eq!(fallback.calls.lock().unwrap().len(), 2);

        // A host pinned after start gets no watch job until restart, but its
        // calls still work through the one-shot peer under the same gate.
        set_host(&db, "admin", "two", Some(&"f".repeat(64))).unwrap();
        assert!(
            !module
                .watch
                .inner
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .hosts
                .contains_key("two")
        );
        module.stop_watch().await;
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod policy_db_tests {
    use super::*;
    use crate::db::Db;

    fn fresh_db() -> Db {
        let db = Db::open_memory().unwrap();
        ensure_policy_schema(&db).unwrap();
        db
    }

    fn fp() -> String {
        "e".repeat(64)
    }

    #[test]
    fn star_grant_unites_with_the_callers_own_grant() {
        let db = fresh_db();
        set_host(&db, "admin", "one", Some(&fp())).unwrap();
        set_grant(
            &db,
            "admin",
            "one",
            "*",
            Some(&json!({"inspect": true, "agents": {"ag-1": ["routines"]}})),
        )
        .unwrap();
        set_grant(
            &db,
            "admin",
            "one",
            "client-a",
            Some(&json!({"channels": {"ch-1": ["tasks"]}})),
        )
        .unwrap();

        let a = load_db_policy(&db, Some("client-a")).unwrap();
        let ops = &a.hosts["one"].operations;
        assert!(ops.inspect);
        assert!(ops.agents.contains_key("ag-1"));
        assert!(ops.channels.contains_key("ch-1"));

        // Another client sees only the '*' grant; no grant at all sees the same.
        let b = load_db_policy(&db, Some("client-b")).unwrap();
        assert!(b.hosts["one"].operations.inspect);
        assert!(b.hosts["one"].operations.channels.is_empty());
        let anonymous = load_db_policy(&db, None).unwrap();
        assert!(anonymous.hosts["one"].operations.channels.is_empty());
        assert!(
            anonymous.hosts["one"]
                .operations
                .agents
                .contains_key("ag-1")
        );
    }

    #[test]
    fn grants_are_validated_and_need_a_pinned_host() {
        let db = fresh_db();
        assert!(set_grant(&db, "admin", "one", "*", Some(&json!({"inspect": true}))).is_err());
        set_host(&db, "admin", "one", Some(&fp())).unwrap();
        assert!(
            set_grant(
                &db,
                "admin",
                "one",
                "*",
                Some(&json!({"agents": {"ag-1": ["bogus"]}}))
            )
            .is_err()
        );
        assert!(set_grant(&db, "admin", "one", "*", Some(&json!({"unknown": true}))).is_err());
        assert!(set_grant(&db, "admin", "one", "bad client id!", Some(&json!({}))).is_err());
        assert!(set_host(&db, "admin", "one", Some("not-hex")).is_err());
    }

    #[test]
    fn unpinning_removes_the_hosts_grants() {
        let db = fresh_db();
        set_host(&db, "admin", "one", Some(&fp())).unwrap();
        set_grant(&db, "admin", "one", "*", Some(&json!({"inspect": true}))).unwrap();
        set_host(&db, "admin", "one", None).unwrap();
        let policy = load_db_policy(&db, None).unwrap();
        assert!(policy.hosts.is_empty());
        let listed = list_policy(&db).unwrap();
        assert!(listed["grants"].as_array().unwrap().is_empty());
    }

    #[test]
    fn every_change_is_audited_with_actor_and_time() {
        let db = fresh_db();
        set_host(&db, "ops-admin", "one", Some(&fp())).unwrap();
        set_grant(
            &db,
            "ops-admin",
            "one",
            "*",
            Some(&json!({"inspect": true})),
        )
        .unwrap();
        set_grant(&db, "ops-admin", "one", "*", None).unwrap();
        let listed = list_policy(&db).unwrap();
        let audit = listed["audit"].as_array().unwrap();
        // Newest first.
        assert_eq!(audit[0]["action"], "revoke");
        assert_eq!(audit[1]["action"], "grant");
        assert_eq!(audit[1]["actor"], "ops-admin");
        assert_eq!(audit[1]["clientId"], "*");
        assert!(audit[1]["at"].as_i64().unwrap() > 0);
    }

    #[cfg(unix)]
    #[test]
    fn file_seeds_the_database_once_and_is_not_read_again() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("stoa-obseed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        let write = |doc: Value| {
            std::fs::write(&path, doc.to_string()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write(json!({"hosts": {"one": {"fingerprint": fp(), "operations": {"inspect": true}}}}));

        let db = fresh_db();
        seed_policy_from_file(&db, Some(&path)).unwrap();
        let seeded = load_db_policy(&db, None).unwrap();
        assert!(seeded.hosts["one"].operations.inspect);

        // An admin revokes the seeded grant; a later start with an edited
        // file must neither restore it nor pin the new host.
        set_grant(&db, "admin", "one", "*", None).unwrap();
        write(json!({"hosts": {
            "one": {"fingerprint": fp(), "operations": {"inspect": true}},
            "two": {"fingerprint": "f".repeat(64)}
        }}));
        seed_policy_from_file(&db, Some(&path)).unwrap();
        let after = load_db_policy(&db, None).unwrap();
        assert!(!after.hosts["one"].operations.inspect);
        assert!(!after.hosts.contains_key("two"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_grant_means_no_operations_tools() {
        let db = fresh_db();
        // Empty database: nothing is pinned, nothing is visible.
        let empty = load_db_policy(&db, Some("client-a")).unwrap();
        assert!(!any_host_visible(Some(&empty), "list_attention"));
        // A pinned host without grants shows no operations tool either.
        set_host(&db, "admin", "one", Some(&fp())).unwrap();
        let pinned = load_db_policy(&db, Some("client-a")).unwrap();
        for tool in OPERATIONS_TOOLS {
            let op = tool.strip_prefix("openbot.").unwrap_or(tool);
            assert!(!any_host_visible(Some(&pinned), op), "{op}");
        }
        // Another client's own grant does not leak to this client.
        set_grant(
            &db,
            "admin",
            "one",
            "client-b",
            Some(&json!({"inspect": true})),
        )
        .unwrap();
        let a = load_db_policy(&db, Some("client-a")).unwrap();
        assert!(!any_host_visible(Some(&a), "list_attention"));
    }

    #[cfg(unix)]
    #[test]
    fn a_seeded_file_without_operations_grants_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("stoa-obseed-deny-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(
            &path,
            json!({"hosts": {"one": {"fingerprint": fp()}}}).to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db = fresh_db();
        seed_policy_from_file(&db, Some(&path)).unwrap();
        let policy = load_db_policy(&db, Some("client-a")).unwrap();
        assert!(policy.hosts.contains_key("one"));
        assert!(!any_host_visible(Some(&policy), "list_attention"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn an_unreadable_policy_database_fails_closed() {
        // No policy tables: every read of the policy fails.
        let db = std::sync::Arc::new(Db::open_memory().unwrap());
        let module = OpenBotModule {
            transport: None,
            session_credential_ref: None,
            secrets_dir: None,
            policy: None,
            peer_binary: None,
            endpoints: None,
            policy_db: Some(db),
            store: None,
            event_status: Default::default(),
            watch: WatchSupervisor::default(),
            change_sink: None,
        };
        assert!(module.current_policy(Some("client-a")).is_none());
        assert!(module.pinned_host_ids().is_empty());
        assert!(!any_host_visible(
            module.current_policy(None).as_ref(),
            "list_attention"
        ));
        let err = module
            .run_operation(
                Some("client-a"),
                "list_attention",
                "one",
                json!({"agentId": null, "kind": null, "offset": 0, "limit": 30}),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OpenBotError::NotConfigured(_)), "{err}");
    }
}
