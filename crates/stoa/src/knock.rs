//! Knock bridge (feature `knock`): wake delivery for mouthpieces.
//!
//! The envelope is the whole protocol — no address book, no ledger, no
//! routing table. Discovery stays in the list tools (`knock.list_subscribers`
//! here); every knock carries its own `reply` address and the receiver never
//! guesses where a reply goes. A receipt means *delivered*, not answered.
//! Inbound text is untrusted: a knock wakes the subscriber, it does not
//! command it.
//!
//! Delivery backends behind one envelope:
//! - `webhook`: generic signed webhook (Standard Webhooks headers). The
//!   signing secret is per-subscriber state in the database: supplied at
//!   registration or generated and shown once.
//! - `mcp-events`: the generic MCP Events surface of this server —
//!   `events/list|subscribe|unsubscribe` on the MCP endpoint, callback
//!   challenge verification, signed webhook delivery, retry/rotation
//!   machinery shared by every event type. Event types are registered
//!   entries in [`event_catalog`]; `knock.message` (selected by the
//!   `label` argument) is merely the first/sole v1 entry, and Dot
//!   subscribing to it is the first live proof of the generic surface,
//!   not a Dot- or knock-specific mechanism (design correction).
//!   Future types (muse reply/approval-state, opencode
//!   session, openbot channel events) register in the same catalog and
//!   reuse the same ownership/scope/challenge/signing rules. Wire
//!   shapes follow OpenAI's MCP Events docs
//!   (developers.openai.com/plugins/build/mcp-events);
//!   whether a given ChatGPT surface is eligible is NOT
//!   proven by this module.
//! - `muse-gadget-stub`: clearly-labelled stub. The Gadget credential
//!   model is now verified (SDK token `mgst_` + BLE pairing yields a
//!   device refresh/access token pair; account-wide, no per-chat grant),
//!   so the stub reason is no longer
//!   "unverified": speaking to Muse needs a Noise XX + Link protocol
//!   client in Rust (fancy, not built), and pairing/credential custody
//!   is the owner's decision. Delivery to this backend fails loudly instead
//!   of pretending until both exist.

use crate::cidr::{Cidr, in_floor};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::hardening::{self, MasterKey};
use crate::opencode::validate_credential_ref;
pub use stoa_wire::{Envelope, MAX_MESSAGE_BYTES, sign, validate_label};

use crate::util::{ct_eq, hex, iso8601_utc, now_secs, random_token, sha256_hex};

pub const BACKEND_WEBHOOK: &str = "webhook";
pub const BACKEND_MCP_EVENTS: &str = "mcp-events";
pub const BACKEND_MUSE_GADGET_STUB: &str = "muse-gadget-stub";
pub const BACKEND_INBOX: &str = "inbox";
pub const EVENT_KNOCK_MESSAGE: &str = "knock.message";

/// What an event's filter names and who may bind it at subscription time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOwnership {
    /// Discovery describes the label syntax. Only the owning principal
    /// and client (or a knock admin) can subscribe to a registered label.
    SubscriberLabel,
    /// Filter argument selects a server-side resource (phase 2:
    /// an OpenBot pinned host). There is no per-principal owner: the
    /// selectable values are supplied by the hosting module at the
    /// surface boundary (empty when that module is not configured,
    /// which makes the type undiscoverable and unsubscribable), and
    /// subscriptions are stored under a namespaced key so they can
    /// never collide with a subscriber label.
    ServerFilter,
}

/// One registered MCP Events event type. The events surface
/// (`events/list|subscribe|unsubscribe`, challenge, signing, retries)
/// is generic; publishing a new type means adding a catalog entry
/// (plus its producer), not new subscription machinery.
#[derive(Clone, Copy)]
pub struct EventType {
    pub name: &'static str,
    pub description: &'static str,
    /// Scope a caller must hold to discover/subscribe this type.
    pub required_scope: &'static str,
    pub ownership: EventOwnership,
    /// The single filter argument subscribers select by.
    pub filter_argument: &'static str,
    /// `inputSchema` for the filter arguments. Only server filters
    /// receive an enumeration of selectable values.
    pub input_schema: fn(&[String]) -> Value,
    /// `payloadSchema` advertised in `events/list`.
    pub payload_schema: fn() -> Value,
}

fn knock_label_input_schema(_: &[String]) -> Value {
    // Clients may cache this before registering their first subscriber.
    // Keep the pattern in sync with stoa_wire::validate_label, which
    // remains authoritative when a client actually subscribes.
    json!({
        "type": "object",
        "properties": {
            "label": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,64}$"}
        },
        "required": ["label"],
        "additionalProperties": false
    })
}

pub const EVENT_OPENBOT_CHANNEL_CHANGED: &str = "openbot.channel_changed";

fn openbot_host_input_schema(hosts: &[String]) -> Value {
    json!({
        "type": "object",
        "properties": {
            "hostId": {"type": "string", "enum": hosts}
        },
        "required": ["hostId"],
        "additionalProperties": false
    })
}

/// Payload of `openbot.channel_changed`: one durable change record,
/// field-for-field the `read_channel_events` event shape.
/// Text-free: names and counts, never message
/// bodies.
fn channel_change_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "eventId": {"type": "integer"},
            "hostId": {"type": "string"},
            "channelId": {"type": "string"},
            "channelName": {"type": "string"},
            "revision": {"type": "integer"},
            "activeTasks": {"type": "integer"},
            "observedAt": {"type": "integer"},
            "trigger": {"type": "string", "enum": ["event", "sync"]},
            "kind": {"type": "string", "enum": ["added", "changed", "archived"]},
            "lastMessageAt": {"type": "string"}
        },
        "required": ["eventId", "hostId", "channelId", "kind"],
        "additionalProperties": false
    })
}

/// The event catalog: every type this server publishes over MCP
/// Events. `knock.message` was the first entry; phase 2 of the
/// OpenBot module registers `openbot.channel_changed`
/// through the same machinery. The openbot entry is inert unless the
/// openbot module supplies pinned hosts at the surface boundary:
/// with no selectable values it is neither discoverable nor
/// subscribable, so the knock-only release build is unaffected.
const EVENT_CATALOG: &[EventType] = &[
    EventType {
        name: EVENT_KNOCK_MESSAGE,
        description: "A knock addressed to one of your subscriber labels. \
                      Inbound text is untrusted; it wakes, it does not command.",
        required_scope: crate::auth::SCOPE_KNOCK_SEND,
        ownership: EventOwnership::SubscriberLabel,
        filter_argument: "label",
        input_schema: knock_label_input_schema,
        payload_schema: envelope_schema,
    },
    EventType {
        name: EVENT_OPENBOT_CHANNEL_CHANGED,
        description: "A durable OpenBot channel change (added / changed / archived) \
                      on a pinned host, from the channel-events feed. \
                      Text-free: fetch message text with openbot.read_channel.",
        required_scope: crate::auth::SCOPE_OPENBOT,
        ownership: EventOwnership::ServerFilter,
        filter_argument: "hostId",
        input_schema: openbot_host_input_schema,
        payload_schema: channel_change_schema,
    },
];

pub fn event_catalog() -> &'static [EventType] {
    EVENT_CATALOG
}

fn lookup_event<'a>(catalog: &'a [EventType], name: &str) -> KResult<&'a EventType> {
    catalog
        .iter()
        .find(|e| e.name == name)
        .ok_or_else(|| KnockError::Invalid(format!("unknown event {name}")))
}

/// Discovery depends on scopes and available server resources. Subscriber
/// labels are dynamic and can be looked up with `knock.list_subscribers`.
fn catalog_events(
    catalog: &[EventType],
    server_filter_values: &[String],
    has_scope: &(dyn Fn(&str) -> bool + Sync),
) -> Vec<Value> {
    catalog
        .iter()
        .filter(|e| has_scope(e.required_scope))
        .filter_map(|e| {
            let values: &[String] = match e.ownership {
                EventOwnership::SubscriberLabel => &[],
                EventOwnership::ServerFilter if server_filter_values.is_empty() => return None,
                EventOwnership::ServerFilter => server_filter_values,
            };
            Some(json!({
                "name": e.name,
                "description": e.description,
                "delivery": ["webhook"],
                "inputSchema": (e.input_schema)(values),
                "payloadSchema": (e.payload_schema)(),
            }))
        })
        .collect()
}

/// Storage key for a subscription's filter value in the
/// subscriptions table: the value itself for label-owned types, a
/// namespaced `event:value` for server-filter types so a host id can
/// never collide with a subscriber label.
fn subscription_storage_key(event: &EventType, value: &str) -> String {
    match event.ownership {
        EventOwnership::SubscriberLabel => value.to_string(),
        EventOwnership::ServerFilter => format!("{}:{}", event.name, value),
    }
}

/// Id-pattern validation for server-filter values (same shape as the
/// OpenBot policy Id pattern): 1-128 chars, first `[A-Za-z0-9_-]`,
/// rest `[A-Za-z0-9._:@-]`.
fn validate_filter_value(value: &str) -> KResult<()> {
    let bytes = value.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'-')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'));
    if ok {
        Ok(())
    } else {
        invalid("filter value must be a valid id")
    }
}
/// MCP Events delivery cap (verified mechanics): one signed POST per event,
/// at most 256 KiB.
pub const MAX_EVENT_BYTES: usize = 256 * 1024;
/// MCP Events subscription TTL: default when `ttlMs` is omitted, floor and
/// cap when it is provided (`ttlMs: null` means no expiry).
pub const DEFAULT_SUBSCRIPTION_TTL_SECS: i64 = 7 * 24 * 3600;
pub const MIN_SUBSCRIPTION_TTL_SECS: i64 = 60;
pub const MAX_SUBSCRIPTION_TTL_SECS: i64 = 30 * 24 * 3600;
/// How long a successful callback challenge is cached per
/// principal+URL+secret before a re-subscribe must re-verify.
pub const VERIFICATION_CACHE_SECS: u64 = 600;
const VERIFICATION_CACHE_MAX: usize = 1024;
/// After an idempotent re-subscribe replaces the signing secret, deliveries
/// are dual-signed (new + previous) for this long so receivers that have
/// not yet picked up the new secret still verify.
pub const SECRET_ROTATION_WINDOW_SECS: i64 = 3600;

#[derive(Debug)]
pub enum KnockError {
    Invalid(String),
    Forbidden(String),
    /// Caller lacks an event type's required scope (per-type rule).
    InsufficientScope(&'static str),
    NotFound(String),
    RateLimited,
    Delivery(String),
    /// MCP Events callback verification failed; JSON-RPC -32015 with
    /// `data.reason` = `reason` (challenge_failed | timeout | unreachable).
    Challenge {
        reason: String,
        message: String,
    },
}

impl From<stoa_wire::WireError> for KnockError {
    fn from(e: stoa_wire::WireError) -> Self {
        KnockError::Invalid(e.0)
    }
}

impl std::fmt::Display for KnockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KnockError::Invalid(m) => write!(f, "invalid knock: {m}"),
            KnockError::Forbidden(m) => write!(f, "forbidden: {m}"),
            KnockError::InsufficientScope(scope) => {
                write!(f, "insufficient_scope: {scope} required")
            }
            KnockError::NotFound(m) => write!(f, "not found: {m}"),
            KnockError::RateLimited => write!(f, "rate limited"),
            KnockError::Delivery(m) => write!(f, "delivery failed: {m}"),
            KnockError::Challenge { message, .. } => {
                write!(f, "callback verification failed: {message}")
            }
        }
    }
}
impl std::error::Error for KnockError {}

impl From<rusqlite::Error> for KnockError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Delivery(err.to_string())
    }
}

impl KnockError {
    pub fn kind(&self) -> &'static str {
        match self {
            KnockError::Invalid(_) => "invalid_params",
            KnockError::Forbidden(_) => "forbidden",
            KnockError::InsufficientScope(_) => "insufficient_scope",
            KnockError::NotFound(_) => "not_found",
            KnockError::RateLimited => "rate_limited",
            KnockError::Delivery(_) => "delivery_failed",
            KnockError::Challenge { .. } => "challenge_failed",
        }
    }
    /// Categorized `data.reason` for the -32015 challenge error.
    pub fn challenge_reason(&self) -> Option<&str> {
        match self {
            KnockError::Challenge { reason, .. } => Some(reason),
            _ => None,
        }
    }
    pub fn required_scope(&self) -> Option<&'static str> {
        match self {
            KnockError::InsufficientScope(scope) => Some(scope),
            _ => None,
        }
    }
    pub fn status(&self) -> u16 {
        match self {
            KnockError::Invalid(_) => 400,
            KnockError::Forbidden(_) | KnockError::InsufficientScope(_) => 403,
            KnockError::NotFound(_) => 404,
            KnockError::RateLimited => 429,
            KnockError::Delivery(_) => 502,
            KnockError::Challenge { .. } => 502,
        }
    }
}

type KResult<T> = Result<T, KnockError>;
fn invalid<T>(m: impl Into<String>) -> KResult<T> {
    Err(KnockError::Invalid(m.into()))
}

#[derive(Debug, Clone, Serialize)]
pub struct Subscriber {
    pub label: String,
    pub backend: String,
    pub owner_principal: String,
    /// OAuth client that claimed the label. `None` when it was claimed
    /// without a client id (dev mode); the ownership predicate treats such
    /// a label as shared by the principal's clients until the owner
    /// re-registers with one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    /// Changes when a name is reclaimed, even in the same second.
    #[serde(skip)]
    pub registration_id: String,
}

/// Result of registering a label. `generated_secret` is set only when the
/// server minted a new webhook signing secret; it is shown once, here.
pub struct Registration {
    pub subscriber: Subscriber,
    pub generated_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Receipt {
    pub correlation_id: String,
    pub to: String,
    /// delivered | duplicate | failed — delivered means the backend accepted
    /// it, never that the subscriber answered.
    pub status: String,
    pub duplicate: bool,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KnockSettings {
    pub rate_per_min: u32,
    pub max_hops: u32,
    pub retry_base: Duration,
    pub max_attempts: u32,
    /// Hardening profile: when set, new webhook signing secrets are derived
    /// from this key (see `hardening`) instead of minted at random.
    pub master_key: Option<MasterKey>,
}

impl Default for KnockSettings {
    fn default() -> Self {
        KnockSettings {
            rate_per_min: 60,
            max_hops: 8,
            retry_base: Duration::from_millis(1000),
            max_attempts: 5,
            master_key: None,
        }
    }
}

pub struct KnockService {
    db: Arc<Db>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Where MCP Events signing secrets live as 0600 files; the DB holds
    /// only the credential_ref (file name), never the secret value.
    secret_store_dir: PathBuf,
    settings: KnockSettings,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Successful callback challenges, keyed by principal|URL|secret-hash,
    /// expiring after VERIFICATION_CACHE_SECS. In-memory only: a restart
    /// simply re-verifies on the next subscribe.
    verified_callbacks: Mutex<HashMap<String, Instant>>,
}

#[allow(dead_code)]
struct EventsSubscription {
    id: String,
    label: String,
    owner_principal: String,
    callback_url: String,
    credential_ref: String,
    prev_credential_ref: Option<String>,
    prev_secret_expires_at: Option<i64>,
    /// None = no expiry (subscribed with `ttlMs: null`).
    expires_at: Option<i64>,
}

/// Decode a stored generic-webhook signing secret:
/// `whsec_<base64>` (Standard Webhooks) or a raw string. Returns key bytes.
/// MCP Events secrets must NOT use this lenient path — see
/// [`decode_whsec_secret`].
pub fn decode_secret(raw: &str) -> Vec<u8> {
    let raw = raw.trim();
    if let Some(b64) = raw.strip_prefix("whsec_")
        && let Ok(bytes) = B64.decode(b64)
    {
        return bytes;
    }
    raw.as_bytes().to_vec()
}

/// Strict MCP Events signing-secret validation (see
/// [`stoa_wire::decode_whsec_secret`]); no raw-bytes fallback.
pub fn decode_whsec_secret(raw: &str) -> KResult<Vec<u8>> {
    Ok(stoa_wire::decode_whsec_secret(raw)?)
}

/// A fresh Standard Webhooks signing secret: `whsec_` + 32 random bytes.
fn new_whsec() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    format!("whsec_{}", B64.encode(buf))
}

/// Callback/endpoint URL shape policy: HTTPS anywhere, HTTP only on
/// loopback (local tests / same-box sidecars) or, when the operator has
/// allowed callback ranges, toward a host that can still resolve into one
/// (an IP literal must already be inside an allowed range). No credentials
/// in the URL. Addresses are checked for real at connect time by
/// `resolve_callback`; this is the early, shape-only refusal.
pub fn validate_endpoint_url(raw: &str, ranges: &[Cidr]) -> KResult<()> {
    let url =
        url::Url::parse(raw).map_err(|_| KnockError::Invalid("endpoint url invalid".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return invalid("endpoint url must not contain credentials");
    }
    let host = url.host_str().unwrap_or_default();
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        return Ok(());
    }
    if url.scheme() == "http" && !ranges.is_empty() {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        match bare.parse::<IpAddr>() {
            Ok(ip) if ranges.iter().any(|r| r.contains(ip)) && !in_floor(ip) => return Ok(()),
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
    invalid("endpoint url must be https (http only on loopback or an allowed callback range)")
}

/// The address policy for one resolved callback address. Never allowed:
/// the floor (link-local, cloud metadata, ...). Otherwise allowed when it is
/// public and the scheme is https, when it is the same-host loopback http
/// allowance, or when it falls inside an operator-allowed range (any scheme).
fn callback_addr_allowed(ip: IpAddr, https: bool, loopback_http: bool, ranges: &[Cidr]) -> bool {
    if in_floor(ip) {
        return false;
    }
    (https && is_public_ip(ip)) || loopback_http || ranges.iter().any(|r| r.contains(ip))
}

/// Is this a globally routable public address? Everything else (private,
/// loopback, link-local, CGNAT, documentation, benchmarking, multicast,
/// reserved, unspecified, IPv4-mapped/6to4/Teredo embeddings of those) is
/// refused for callback URLs — SSRF defence, not just URL-shape policy.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 "this host"
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF special
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240) // 240.0.0.0/4 reserved (incl. broadcast)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = ip.segments();
    // Only global unicast 2000::/3, minus special-purpose blocks inside it.
    if seg[0] & 0xe000 != 0x2000 {
        return false; // loopback/unspecified/multicast/link-local/ULA/site-local
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false; // documentation 2001:db8::/32
    }
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false; // Teredo 2001::/32 (embeds an IPv4)
    }
    if seg[0] == 0x2001 && seg[1] == 0x0002 {
        return false; // benchmarking 2001:2::/48
    }
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020 {
        return false; // ORCHIDv2 2001:20::/28
    }
    if seg[0] == 0x2002 {
        // 6to4 2002::/16 embeds the relay IPv4 in the next 32 bits.
        let v4 = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        return is_public_ipv4(v4);
    }
    true
}

/// Resolve a callback URL's host and validate every resulting address.
/// Returns the pinned addresses to connect to, so the address that was
/// validated is the address that is dialed (no DNS-rebinding window
/// between check and connect). The one exception is the existing
/// test/sidecar allowance: plain HTTP on a loopback host, which may
/// resolve to loopback. Anything else must be public https or inside an
/// operator-allowed range, and every resolved address must pass: a name
/// that answers with one allowed and one disallowed address is refused.
/// Link-local and metadata addresses are refused regardless of `ranges`.
async fn resolve_callback(url: &url::Url, ranges: &[Cidr]) -> KResult<Vec<SocketAddr>> {
    validate_endpoint_url(url.as_str(), ranges)?;
    let host = url
        .host_str()
        .ok_or_else(|| KnockError::Invalid("callback url has no host".into()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| KnockError::Invalid("callback url has no port".into()))?;
    let loopback_http =
        url.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = bare_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| KnockError::Delivery(format!("callback host does not resolve: {e}")))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(KnockError::Delivery(
            "callback host does not resolve".into(),
        ));
    }
    let https = url.scheme() == "https";
    for addr in &addrs {
        if !callback_addr_allowed(addr.ip(), https, loopback_http, ranges) {
            return invalid(format!(
                "callback host resolves to a disallowed address {}",
                addr.ip()
            ));
        }
    }
    Ok(addrs)
}

/// HTTP client pinned to the validated addresses for `url`'s host (TLS
/// SNI / certificate verification still use the hostname), redirects
/// never followed. Built per challenge/delivery attempt: knock volume is
/// low and pinning is the point.
fn pinned_client(url: &url::Url, addrs: &[SocketAddr]) -> KResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("stoa/", env!("CARGO_PKG_VERSION")));
    if let Some(host) = url.host_str()
        && host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_err()
    {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
        .build()
        .map_err(|e| KnockError::Delivery(format!("callback client build failed: {e}")))
}

/// Ownership predicate: a label belongs to the caller when
/// the principal matches AND the label is either unbound (claimed without
/// a client id, `owner_client_id` NULL — shared by the principal's clients
/// until the owner re-registers) or bound to the caller's own client_id. A caller
/// with no client_id (dev mode) matches only unbound labels.
fn is_owner(sub: &Subscriber, principal: &str, client_id: Option<&str>) -> bool {
    matches_owner(
        &sub.owner_principal,
        sub.owner_client_id.as_deref(),
        principal,
        client_id,
    )
}

fn matches_owner(owner: &str, bound: Option<&str>, principal: &str, client: Option<&str>) -> bool {
    owner == principal && (bound.is_none() || bound == client)
}

fn delivery_outcome(backend: &str, delivered: bool) -> &'static str {
    match (backend, delivered) {
        (BACKEND_INBOX, true) => "inbox_stored",
        (BACKEND_MCP_EVENTS | BACKEND_WEBHOOK, true) => "callback_accepted",
        _ => "failed",
    }
}

fn registration_deadline(now: i64, ttl_seconds: i64) -> KResult<i64> {
    now.checked_add(ttl_seconds)
        .filter(|_| ttl_seconds > 0)
        .ok_or_else(|| {
            KnockError::Invalid("ttl_seconds must be a positive lifetime in seconds".into())
        })
}

// Permanent labels retain their established derivation. A temporary
// registration can expire without the owner's involvement, so its new
// owner must never get the previous generation's derived signing secret.
fn signing_label(label: &str, registration_id: &str, expires_at: Option<i64>) -> String {
    if expires_at.is_some() {
        format!("{label}:{registration_id}")
    } else {
        label.to_owned()
    }
}

fn require_owner(
    sub: &Subscriber,
    principal: &str,
    client_id: Option<&str>,
    admin: bool,
) -> KResult<()> {
    if admin || is_owner(sub, principal, client_id) {
        return Ok(());
    }
    Err(KnockError::Forbidden(format!(
        "label {} is owned by another principal or client",
        sub.label
    )))
}

impl KnockService {
    pub fn new(
        db: Arc<Db>,
        secret_store_dir: PathBuf,
        settings: KnockSettings,
    ) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&secret_store_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&secret_store_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Arc::new(KnockService {
            db,
            clock: Arc::new(now_secs),
            secret_store_dir,
            settings,
            rate: Mutex::new(HashMap::new()),
            verified_callbacks: Mutex::new(HashMap::new()),
        }))
    }

    /// A new webhook signing secret: `(stored form, shown once)`. With the
    /// hardening profile the stored form is a version marker and the shown
    /// value is derived from the master key; otherwise both are the random
    /// secret.
    fn mint_webhook_secret(&self, label: &str, old: Option<&str>) -> (String, String) {
        match &self.settings.master_key {
            None => {
                let secret = new_whsec();
                (secret.clone(), secret)
            }
            Some(key) => {
                let version = old.and_then(hardening::parse_derived_marker).unwrap_or(0) + 1;
                (
                    hardening::derived_marker(version),
                    hardening::derive_webhook_secret(key, label, version),
                )
            }
        }
    }

    /// The signing secret a stored value stands for: a derived marker is
    /// recomputed from the master key, anything else is the secret itself.
    fn resolve_stored_secret(&self, label: &str, stored: &str) -> KResult<String> {
        match hardening::parse_derived_marker(stored) {
            None => Ok(stored.to_string()),
            Some(version) => {
                let key = self.settings.master_key.as_ref().ok_or_else(|| {
                    KnockError::Delivery(
                        "webhook secret is derived, but the hardening master key is not configured"
                            .into(),
                    )
                })?;
                Ok(hardening::derive_webhook_secret(key, label, version))
            }
        }
    }

    /// Current and still-valid previous webhook secrets for a label.
    fn stored_webhook_secrets(
        conn: &Connection,
        label: &str,
    ) -> KResult<(Option<String>, Option<String>, Option<i64>)> {
        conn.query_row(
            "SELECT signing_secret,prev_signing_secret,prev_secret_expires_at \
                 FROM knock_subscribers WHERE label=?1",
            params![label],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| KnockError::Delivery(e.to_string()))
        .map(|o| o.unwrap_or((None, None, None)))
    }

    // ---- subscriber registry ----

    fn now(&self) -> i64 {
        (self.clock)()
    }

    // Expiry and explicit unregister have the same effect. Keep the
    // registration locked until its messages and callbacks are gone, so a
    // new owner cannot race cleanup or inherit delivery deduplication.
    fn remove_registration(&self, conn: &Connection, label: &str) -> KResult<()> {
        let mut stmt = conn.prepare(
            "SELECT credential_ref,prev_credential_ref FROM knock_events_subscriptions WHERE label=?1"
        )?;
        let files = stmt
            .query_map([label], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        conn.execute(
            "DELETE FROM knock_events_subscriptions WHERE label=?1",
            [label],
        )?;
        conn.execute("DELETE FROM knock_inbox WHERE label=?1", [label])?;
        conn.execute("DELETE FROM knock_deliveries WHERE to_label=?1", [label])?;
        conn.execute("DELETE FROM knock_subscribers WHERE label=?1", [label])?;
        for (current, previous) in files {
            for name in std::iter::once(current).chain(previous) {
                if validate_credential_ref(&name).is_ok() {
                    let _ = std::fs::remove_file(self.secret_store_dir.join(name));
                }
            }
        }
        Ok(())
    }

    /// Sweep due rows on access, including after restart. Read-only
    /// requests need no write transaction while nothing is due.
    fn purge_expired(&self) -> KResult<()> {
        let mut conn = self.db.conn();
        let now = self.now();
        if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM knock_subscribers WHERE expires_at<=?1)",
            [now],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let due = tx
            .prepare("SELECT label FROM knock_subscribers WHERE expires_at<=?1")?
            .query_map([now], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for label in due {
            self.remove_registration(&tx, &label)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn get_subscriber(&self, label: &str) -> KResult<Option<Subscriber>> {
        self.purge_expired()?;
        Self::subscriber_on(&self.db.conn(), label, self.now())
    }

    fn subscriber_on(conn: &Connection, label: &str, now: i64) -> KResult<Option<Subscriber>> {
        let row = conn
            .query_row(
                "SELECT label,backend,owner_principal,endpoint_url,created_at,owner_client_id,expires_at,registration_id \
                 FROM knock_subscribers WHERE label=?1 AND (expires_at IS NULL OR expires_at>?2)",
                params![label,now],
                |r| {
                    Ok(Subscriber {
                        label: r.get(0)?,
                        backend: r.get(1)?,
                        owner_principal: r.get(2)?,
                        endpoint_url: r.get(3)?,
                        created_at: r.get(4)?,
                        owner_client_id: r.get(5)?,
                        expires_at: r.get(6)?,
                        registration_id: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(row)
    }

    /// Claim or update a label. The label is bound to the authenticated
    /// principal + client that first claims it: another principal — or
    /// another client of the same principal, once the label is bound —
    /// cannot register, re-point, or subscribe to it (admin excepted).
    /// Without this, any MCP client could register/subscribe as `dot`
    /// and receive Dot's knocks; without the client binding, two
    /// agents sharing one user principal could read each other's inbox.
    #[allow(clippy::too_many_arguments)]
    pub fn register_subscriber(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
        label: &str,
        backend: &str,
        endpoint_url: Option<&str>,
        secret: Option<&str>,
        rotate_secret: bool,
    ) -> KResult<Registration> {
        self.register_subscriber_with_ttl(
            principal,
            client_id,
            admin,
            label,
            backend,
            endpoint_url,
            secret,
            rotate_secret,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_subscriber_with_ttl(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
        label: &str,
        backend: &str,
        endpoint_url: Option<&str>,
        secret: Option<&str>,
        rotate_secret: bool,
        ttl_seconds: Option<i64>,
    ) -> KResult<Registration> {
        validate_label(label)?;
        match backend {
            BACKEND_WEBHOOK => {
                let url = endpoint_url.ok_or_else(|| {
                    KnockError::Invalid("webhook backend requires endpoint_url".into())
                })?;
                validate_endpoint_url(url, &self.db.active_callback_ranges())?;
                if secret.is_some() && rotate_secret {
                    return invalid("pass either secret or rotate_secret, not both");
                }
                if let Some(s) = secret {
                    decode_whsec_secret(s).map_err(|e| match e {
                        KnockError::Invalid(m) => KnockError::Invalid(m.replace("delivery.", "")),
                        other => other,
                    })?;
                }
            }
            BACKEND_MCP_EVENTS | BACKEND_MUSE_GADGET_STUB | BACKEND_INBOX => {
                if secret.is_some() || rotate_secret {
                    return invalid("secret and rotate_secret apply only to the webhook backend");
                }
                if let Some(url) = endpoint_url {
                    validate_endpoint_url(url, &self.db.active_callback_ranges())?;
                }
            }
            other => return invalid(format!("unknown backend {other}")),
        }
        let mut conn = self.db.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.now();
        let expires_at = ttl_seconds
            .map(|n| registration_deadline(now, n))
            .transpose()?;
        let existing = Self::subscriber_on(&tx, label, now)?;
        let (registration_id, expires_at) = if let Some(existing) = &existing {
            require_owner(existing, principal, client_id, admin)?;
            (existing.registration_id.clone(), existing.expires_at)
        } else {
            // A prior generation may have expired without another read.
            self.remove_registration(&tx, label)?;
            (hex(&rand::random::<[u8; 16]>()), expires_at)
        };
        // The binding is (re)written only by a caller who owns the label
        // under the predicate (or claims it fresh): that is what binds an
        // unbound label to the client that re-registers it. An
        // admin updating someone else's label leaves the binding alone.
        let caller_owns = existing
            .as_ref()
            .map(|e| is_owner(e, principal, client_id))
            .unwrap_or(true);

        // Webhook signing secret: keep, supply, rotate, or mint.
        let mut generated_secret = None;
        let (mut cur, mut prev, mut prev_exp): (Option<String>, Option<String>, Option<i64>) =
            (None, None, None);
        if backend == BACKEND_WEBHOOK {
            let signing_label = signing_label(label, &registration_id, expires_at);
            let (old, old_prev, old_exp) = Self::stored_webhook_secrets(&tx, label)?;
            let new: Option<(String, Option<String>)> = match (secret, rotate_secret) {
                (Some(s), _) => Some((s.to_string(), None)),
                (None, true) => {
                    let (stored, shown) = self.mint_webhook_secret(&signing_label, old.as_deref());
                    Some((stored, Some(shown)))
                }
                (None, false) if old.is_none() => {
                    let (stored, shown) = self.mint_webhook_secret(&signing_label, None);
                    Some((stored, Some(shown)))
                }
                (None, false) => None,
            };
            match new {
                Some((new, shown)) if old.as_deref() != Some(new.as_str()) => {
                    generated_secret = shown;
                    if old.is_some() {
                        prev = old;
                        prev_exp = Some(now + SECRET_ROTATION_WINDOW_SECS);
                    }
                    cur = Some(new);
                }
                _ => {
                    cur = old;
                    prev = old_prev;
                    prev_exp = old_exp;
                }
            }
        }
        // Updating a registration never changes its lifetime or generation.
        tx.execute(
                "INSERT INTO knock_subscribers(label,backend,owner_principal,endpoint_url,created_at,owner_client_id,signing_secret,prev_signing_secret,prev_secret_expires_at,expires_at,registration_id) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) \
                 ON CONFLICT(label) DO UPDATE SET backend=excluded.backend, \
                   endpoint_url=excluded.endpoint_url, \
                   signing_secret=excluded.signing_secret, \
                   prev_signing_secret=excluded.prev_signing_secret, \
                   prev_secret_expires_at=excluded.prev_secret_expires_at",
                params![
                    label,
                    backend,
                    principal,
                    endpoint_url,
                    now,
                    client_id,
                    cur,
                    prev,
                    prev_exp,
                    expires_at,
                    registration_id
                ],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        if caller_owns {
            tx.execute(
                "UPDATE knock_subscribers SET owner_client_id=?1 WHERE label=?2",
                params![client_id, label],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        }
        let subscriber = Self::subscriber_on(&tx, label, now)?
            .ok_or_else(|| KnockError::Delivery("subscriber vanished".into()))?;
        tx.commit()?;
        Ok(Registration {
            subscriber,
            generated_secret,
        })
    }

    pub fn renew_subscriber(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
        label: &str,
        ttl_seconds: i64,
    ) -> KResult<i64> {
        validate_label(label)?;
        self.purge_expired()?;
        let mut conn = self.db.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.now();
        let expiry = registration_deadline(now, ttl_seconds)?;
        let sub = Self::subscriber_on(&tx, label, now)?
            .ok_or_else(|| KnockError::NotFound(format!("no subscriber {label}")))?;
        require_owner(&sub, principal, client_id, admin)?;
        if sub.expires_at.is_none() {
            return invalid("permanent labels cannot be renewed");
        }
        tx.execute(
            "UPDATE knock_subscribers SET expires_at=?1 WHERE label=?2",
            params![expiry, label],
        )?;
        tx.commit()?;
        Ok(expiry)
    }

    pub fn unregister_subscriber(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
        label: &str,
    ) -> KResult<bool> {
        self.purge_expired()?;
        let mut conn = self.db.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(existing) = Self::subscriber_on(&tx, label, self.now())? else {
            return Ok(false);
        };
        require_owner(&existing, principal, client_id, admin)?;
        self.remove_registration(&tx, label)?;
        tx.commit()?;
        Ok(true)
    }

    /// Discovery view: label + backend only. Endpoints, credential refs and
    /// owner principals are not other clients' business.
    pub fn list_subscribers(&self) -> KResult<Vec<Value>> {
        self.discover(None)
    }

    pub fn list_subscribers_for(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
    ) -> KResult<Vec<Value>> {
        self.discover(Some((principal, client_id, admin)))
    }

    fn discover(&self, viewer: Option<(&str, Option<&str>, bool)>) -> KResult<Vec<Value>> {
        // Take one read snapshot. Expiry filters apply even before the next
        // cleanup. Reading discovery must never trigger a probe or an ack.
        let conn = self.db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT s.label, s.backend, s.created_at, s.owner_principal, s.owner_client_id,
                        s.expires_at, s.last_delivery_outcome, s.last_delivery_at,
                        CASE WHEN s.backend = 'mcp-events' THEN
                          (SELECT count(*) FROM knock_events_subscriptions e
                           WHERE e.label = s.label AND (e.expires_at IS NULL OR e.expires_at > ?1))
                        END
                 FROM knock_subscribers s
                 WHERE s.expires_at IS NULL OR s.expires_at > ?1
                 ORDER BY s.label",
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let rows = stmt
            .query_map([self.now()], |r| {
                let mut item = json!({
                    "label": r.get::<_, String>(0)?,
                    "backend": r.get::<_, String>(1)?,
                    "created_at": r.get::<_, i64>(2)?,
                });
                let owner: String = r.get(3)?;
                let bound: Option<String> = r.get(4)?;
                if viewer.is_some_and(|(principal, client, admin)| {
                    admin || matches_owner(&owner, bound.as_deref(), principal, client)
                }) {
                    item["expires_at"] = json!(r.get::<_, Option<i64>>(5)?);
                    let outcome: Option<String> = r.get(6)?;
                    let at: Option<i64> = r.get(7)?;
                    item["last_delivery"] = match (outcome.as_deref(), at) {
                        (
                            Some(outcome @ ("inbox_stored" | "callback_accepted" | "failed")),
                            Some(at),
                        ) => json!({"outcome": outcome, "at": at}),
                        _ => Value::Null,
                    };
                    if let Some(count) = r.get::<_, Option<i64>>(8)? {
                        item["active_subscriptions"] = json!(count);
                    }
                }
                Ok(item)
            })
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| KnockError::Delivery(e.to_string()))
    }

    // The generation stays stable for renewals but changes on re-registration
    // after removal. A late callback cannot write to a new owner's row.
    fn record_delivery(&self, subscriber: &Subscriber, delivered: bool) -> KResult<()> {
        self.db
            .conn()
            .execute(
                "UPDATE knock_subscribers SET last_delivery_outcome=?1, last_delivery_at=?2
                 WHERE label=?3 AND registration_id=?4 AND backend=?5 AND (expires_at IS NULL OR expires_at>?2)",
                params![
                    delivery_outcome(&subscriber.backend, delivered),
                    self.now(),
                    subscriber.label,
                    subscriber.registration_id,
                    subscriber.backend
                ],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(())
    }

    // ---- send path ----

    fn require_current(conn: &Connection, sub: &Subscriber, now: i64) -> KResult<()> {
        if Self::subscriber_on(conn, &sub.label, now)?.is_some_and(|s| {
            s.registration_id == sub.registration_id
                && s.backend == sub.backend
                && s.endpoint_url == sub.endpoint_url
        }) {
            return Ok(());
        }
        Err(KnockError::NotFound(
            "subscriber registration ended or changed".into(),
        ))
    }

    fn check_rate(&self, sender: &str) -> KResult<()> {
        let now = Instant::now();
        let mut rate = self.rate.lock().unwrap();
        let hits = rate.entry(sender.to_string()).or_default();
        while hits
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            hits.pop_front();
        }
        if hits.len() as u32 >= self.settings.rate_per_min {
            return Err(KnockError::RateLimited);
        }
        hits.push_back(now);
        Ok(())
    }

    /// Stored envelopes for labels owned by the caller (principal +
    /// client; the `inbox` backend's read side). Newest first.
    /// Listing never marks read — acknowledgement is explicit via
    /// `inbox_ack`, so a crashed or interrupted reader loses nothing.
    pub fn inbox_list(
        &self,
        principal: &str,
        client_id: Option<&str>,
        label: Option<&str>,
        include_read: bool,
        limit: i64,
    ) -> KResult<Vec<Value>> {
        self.purge_expired()?;
        let conn = self.db.conn();
        let now = self.now();
        if let Some(l) = label {
            let sub = Self::subscriber_on(&conn, l, now)?
                .ok_or_else(|| KnockError::NotFound(format!("no subscriber {l}")))?;
            require_owner(&sub, principal, client_id, false)?;
        }
        // Check ownership in the query itself so a reclaimed name cannot
        // be used to read the next owner's messages.
        let mut stmt = conn.prepare(
            "SELECT event_id,i.label,envelope,received_at,read_at FROM knock_inbox i \
             JOIN knock_subscribers s ON s.label=i.label \
             WHERE (?1 IS NULL OR i.label=?1) AND (?2 OR read_at IS NULL) \
             AND s.owner_principal=?3 AND (s.owner_client_id IS NULL OR s.owner_client_id=?4) \
             AND (s.expires_at IS NULL OR s.expires_at>?5) \
             ORDER BY received_at DESC, event_id DESC LIMIT ?6",
        )?;
        let rows = stmt
            .query_map(
                params![
                    label,
                    include_read,
                    principal,
                    client_id,
                    now,
                    limit.clamp(1, 200)
                ],
                |r| {
                    let raw: String = r.get(2)?;
                    let envelope: Value =
                        serde_json::from_str(&raw).unwrap_or_else(|_| json!({"raw": raw}));
                    Ok(json!({
                        "event_id": r.get::<_, String>(0)?,
                        "label": r.get::<_, String>(1)?,
                        "envelope": envelope,
                        "received_at": r.get::<_, i64>(3)?,
                        "read_at": r.get::<_, Option<i64>>(4)?,
                    }))
                },
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KnockError::Delivery(e.to_string()))?);
        }
        Ok(out)
    }

    /// Mark stored envelopes read. Only rows on labels the caller owns
    /// are touched; unknown or foreign event ids are ignored. Returns
    /// how many were newly marked.
    pub fn inbox_ack(
        &self,
        principal: &str,
        client_id: Option<&str>,
        event_ids: &[String],
    ) -> KResult<usize> {
        if event_ids.is_empty() {
            return Ok(0);
        }
        self.purge_expired()?;
        let id_ph = event_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "UPDATE knock_inbox SET read_at=? WHERE read_at IS NULL \
             AND label IN (SELECT label FROM knock_subscribers WHERE owner_principal=? \
                  AND (owner_client_id IS NULL OR owner_client_id=?) \
                  AND (expires_at IS NULL OR expires_at>?)) AND event_id IN ({id_ph})"
        );
        let now = self.now();
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&now, &principal, &client_id, &now];
        for id in event_ids {
            params.push(id);
        }
        let n = self
            .db
            .conn()
            .execute(&sql, params.as_slice())
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(n)
    }

    pub async fn send(&self, sender: &str, envelope: &Envelope) -> KResult<Receipt> {
        envelope.validate(self.settings.max_hops)?;
        self.check_rate(sender)?;
        let subscriber = self
            .get_subscriber(&envelope.to)?
            .ok_or_else(|| KnockError::NotFound(format!("no subscriber {}", envelope.to)))?;
        // Dedup: first writer wins the (correlation_id, label) row and is
        // the only one that delivers. A repeat gets the prior outcome.
        let now = self.now();
        let inserted = self.db.conn().execute(
                "INSERT OR IGNORE INTO knock_deliveries(correlation_id,to_label,sender,status,created_at) \
                 SELECT ?1,?2,?3,'pending',?4 WHERE EXISTS (SELECT 1 FROM knock_subscribers \
                   WHERE label=?2 AND registration_id=?5 AND (expires_at IS NULL OR expires_at>?4))",
                params![envelope.correlation_id, envelope.to, sender, now,subscriber.registration_id],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        if inserted == 0 {
            Self::require_current(&self.db.conn(), &subscriber, self.now())?;
            let prior: Option<String> = self
                .db
                .conn()
                .query_row(
                    "SELECT status FROM knock_deliveries WHERE correlation_id=?1 AND to_label=?2",
                    params![envelope.correlation_id, envelope.to],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KnockError::Delivery(e.to_string()))?;
            return Ok(Receipt {
                correlation_id: envelope.correlation_id.clone(),
                to: envelope.to.clone(),
                status: "duplicate".into(),
                duplicate: true,
                backend: subscriber.backend,
                detail: Some(format!(
                    "already recorded with status {}",
                    prior.unwrap_or_else(|| "unknown".into())
                )),
            });
        }
        let outcome = self.deliver(&subscriber, envelope).await;
        // Never turn a successful delivery into a retry when only the
        // diagnostic write failed. Do not log sender or callback details.
        if self.record_delivery(&subscriber, outcome.is_ok()).is_err() {
            tracing::warn!("could not record knock delivery outcome");
        }
        let (status, detail) = match &outcome {
            Ok(()) => ("delivered", None),
            Err(e) => ("failed", Some(e.to_string())),
        };
        let _ = self.db.conn().execute(
            "UPDATE knock_deliveries SET status=?3, detail=?4 WHERE correlation_id=?1 AND to_label=?2 \
             AND EXISTS (SELECT 1 FROM knock_subscribers WHERE label=?2 AND registration_id=?5 \
                 AND (expires_at IS NULL OR expires_at>?6))",
            params![envelope.correlation_id, envelope.to, status, detail,subscriber.registration_id,self.now()],
        );
        Ok(Receipt {
            correlation_id: envelope.correlation_id.clone(),
            to: envelope.to.clone(),
            status: status.into(),
            duplicate: false,
            backend: subscriber.backend,
            detail,
        })
    }

    async fn deliver(&self, subscriber: &Subscriber, envelope: &Envelope) -> KResult<()> {
        match subscriber.backend.as_str() {
            BACKEND_WEBHOOK => {
                let url = subscriber.endpoint_url.clone().ok_or_else(|| {
                    KnockError::Delivery("webhook subscriber has no endpoint".into())
                })?;
                let secrets = self.webhook_signing_secrets(subscriber)?;
                let body = event_body(envelope);
                self.post_signed(
                    &url,
                    &secrets,
                    &envelope.event_id(),
                    None,
                    &body,
                    Some(subscriber),
                )
                .await
                .map_err(|o| match o {
                    PostOutcome::Gone => {
                        KnockError::Delivery("webhook endpoint returned 410".into())
                    }
                    PostOutcome::Failed(m) => KnockError::Delivery(m),
                })
            }
            BACKEND_MCP_EVENTS => {
                let now = self.now();
                let subs: Vec<EventsSubscription> = self
                    .events_subscriptions_for(&subscriber.label)?
                    .into_iter()
                    .filter(|s| s.expires_at.is_none_or(|e| e > now))
                    .collect();
                if subs.is_empty() {
                    return Err(KnockError::Delivery(format!(
                        "no active MCP Events subscription for {}",
                        subscriber.label
                    )));
                }
                let body = mcp_events_body(envelope);
                let (delivered, last_err) = self
                    .post_to_subscriptions(&subs, &envelope.event_id(), &body, Some(subscriber))
                    .await;
                if delivered > 0 {
                    Ok(())
                } else {
                    Err(KnockError::Delivery(
                        last_err.unwrap_or_else(|| "no subscription accepted".into()),
                    ))
                }
            }
            BACKEND_INBOX => {
                // Store-and-forward: the envelope lands in the label
                // owner's inbox (knock.inbox reads it back). Delivered
                // means stored, not answered — same receipt semantics
                // as every backend. Dedup is the deliveries ledger's
                // job; INSERT OR IGNORE is belt-and-braces.
                let body = serde_json::to_string(envelope)
                    .map_err(|e| KnockError::Delivery(e.to_string()))?;
                let inserted = self
                    .db
                    .conn()
                    .execute(
                        "INSERT OR IGNORE INTO knock_inbox(event_id,label,envelope,received_at) \
                         SELECT ?1,?2,?3,?4 WHERE EXISTS (SELECT 1 FROM knock_subscribers \
                          WHERE label=?2 AND registration_id=?5 AND backend='inbox' \
                          AND (expires_at IS NULL OR expires_at>?4))",
                        params![
                            envelope.event_id(),
                            subscriber.label,
                            body,
                            self.now(),
                            subscriber.registration_id
                        ],
                    )
                    .map_err(|e| KnockError::Delivery(e.to_string()))?;
                if inserted == 0 {
                    Self::require_current(&self.db.conn(), subscriber, self.now())?;
                }
                Ok(())
            }
            BACKEND_MUSE_GADGET_STUB => Err(KnockError::Delivery(
                "muse-gadget-stub: delivery not implemented — phase 1 provides \
                 credential files, token refresh and VM wake (muse_gadget); \
                 the Noise XX / WSS / envelope transport that carries chat \
                 sends is not built; knock recorded, not delivered"
                    .into(),
            )),
            other => Err(KnockError::Delivery(format!("unknown backend {other}"))),
        }
    }

    /// POST a signed MCP Events body to every subscription in `subs`
    /// (dual-signing inside the secret-rotation window; a 410 removes
    /// the subscription). Returns how many accepted, plus the last
    /// failure message if any.
    async fn post_to_subscriptions(
        &self,
        subs: &[EventsSubscription],
        event_id: &str,
        body: &[u8],
        subscriber: Option<&Subscriber>,
    ) -> (usize, Option<String>) {
        let now = self.now();
        let mut delivered = 0usize;
        let mut last_err = None;
        for sub in subs {
            let current = match self.read_stored_secret(&sub.credential_ref) {
                Ok(secret) => secret,
                Err(e) => {
                    last_err = Some(e.to_string());
                    continue;
                }
            };
            let mut secrets = vec![current];
            if let (Some(prev), Some(until)) =
                (&sub.prev_credential_ref, sub.prev_secret_expires_at)
                && until > now
                && let Ok(prev_secret) = self.read_stored_secret(prev)
            {
                secrets.push(prev_secret);
            }
            match self
                .post_signed(
                    &sub.callback_url,
                    &secrets,
                    event_id,
                    Some(sub),
                    body,
                    subscriber,
                )
                .await
            {
                Ok(()) => delivered += 1,
                Err(PostOutcome::Gone) => {
                    // 410: subscription is gone at the receiver; stop.
                    let _ = self.delete_events_subscription(&sub.id, subscriber);
                    last_err = Some("callback returned 410; subscription removed".into());
                }
                Err(PostOutcome::Failed(m)) => last_err = Some(m),
            }
        }
        (delivered, last_err)
    }

    /// Generic MCP Events publish for non-knock producers (phase 2:
    /// OpenBot channel changes). Delivers `data` to every live
    /// subscription for (`event_name`, `filter_value`) with the same
    /// body shape, signing and 410 handling as a knock. Returns how
    /// many subscriptions accepted; zero subscriptions is `Ok(0)`,
    /// not an error (a change feed has no guaranteed audience), while
    /// subscriptions that all fail are a delivery error.
    pub async fn publish_event(
        &self,
        event_name: &str,
        filter_value: &str,
        event_id: &str,
        data: &Value,
    ) -> KResult<usize> {
        let event = lookup_event(event_catalog(), event_name)?;
        let key = subscription_storage_key(event, filter_value);
        let subscriber = match event.ownership {
            EventOwnership::SubscriberLabel => match self.get_subscriber(&key)? {
                Some(s) if s.backend == BACKEND_MCP_EVENTS => Some(s),
                _ => return Ok(0),
            },
            EventOwnership::ServerFilter => None,
        };
        let now = self.now();
        let subs: Vec<EventsSubscription> = self
            .events_subscriptions_for(&key)?
            .into_iter()
            .filter(|s| s.expires_at.is_none_or(|e| e > now))
            .collect();
        if subs.is_empty() {
            return Ok(0);
        }
        let body = serde_json::to_vec(&json!({
            "eventId": event_id,
            "name": event.name,
            "timestamp": iso8601_utc(now),
            "data": data,
            "cursor": Value::Null,
        }))
        .unwrap_or_default();
        let (delivered, last_err) = self
            .post_to_subscriptions(&subs, event_id, &body, subscriber.as_ref())
            .await;
        if delivered == 0 {
            return Err(KnockError::Delivery(
                last_err.unwrap_or_else(|| "no subscription accepted".into()),
            ));
        }
        Ok(delivered)
    }

    /// Signed POST with Standard Webhooks headers. Retries with exponential
    /// backoff; never retries 410/413; event ID is stable across retries
    /// while timestamp/signature are fresh per attempt; redirects are not
    /// followed. Every attempt re-resolves the host, refuses non-public
    /// addresses, and dials only the validated addresses (IP pinning), so
    /// a DNS answer that changes between attempts cannot redirect the
    /// delivery somewhere private. `secrets` >1 dual-signs (rotation).
    async fn post_signed(
        &self,
        url: &str,
        secrets: &[Vec<u8>],
        event_id: &str,
        subscription: Option<&EventsSubscription>,
        body: &[u8],
        subscriber: Option<&Subscriber>,
    ) -> Result<(), PostOutcome> {
        if body.len() > MAX_EVENT_BYTES {
            return Err(PostOutcome::Failed(format!(
                "event body {} bytes exceeds {MAX_EVENT_BYTES}",
                body.len()
            )));
        }
        let parsed =
            url::Url::parse(url).map_err(|_| PostOutcome::Failed("callback url invalid".into()))?;
        let mut last = String::new();
        for attempt in 0..self.settings.max_attempts.max(1) {
            if attempt > 0 {
                let backoff = self.settings.retry_base * 2u32.pow(attempt - 1);
                tokio::time::sleep(backoff).await;
            }
            let client = match resolve_callback(&parsed, &self.db.active_callback_ranges()).await {
                Ok(addrs) => match pinned_client(&parsed, &addrs) {
                    Ok(c) => c,
                    Err(e) => return Err(PostOutcome::Failed(e.to_string())),
                },
                // SSRF/policy refusal: never retry. Transient DNS failure:
                // retry like any other delivery failure.
                Err(e @ KnockError::Invalid(_)) => {
                    return Err(PostOutcome::Failed(e.to_string()));
                }
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            // A retry, DNS resolution or another callback may outlive the
            // registration. Never send its payload to a replacement.
            let ts = self.now();
            if let Some(s) = subscriber {
                Self::require_current(&self.db.conn(), s, ts)
                    .map_err(|e| PostOutcome::Failed(e.to_string()))?;
            }
            if subscription.is_some_and(|sub| sub.expires_at.is_some_and(|e| e <= ts)) {
                return Err(PostOutcome::Failed("event subscription expired".into()));
            }
            let signature = secrets
                .iter()
                .map(|secret| sign(secret, event_id, ts, body))
                .collect::<Vec<_>>()
                .join(" ");
            let mut req = client
                .post(url)
                .timeout(Duration::from_secs(10))
                .header("content-type", "application/json")
                .header("webhook-id", event_id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", signature);
            if let Some(sub) = subscription {
                req = req.header("x-mcp-subscription-id", &sub.id);
            }
            match req.body(body.to_vec()).send().await {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) if r.status().as_u16() == 410 => return Err(PostOutcome::Gone),
                Ok(r) if r.status().as_u16() == 413 => {
                    return Err(PostOutcome::Failed("callback returned 413".into()));
                }
                Ok(r) => last = format!("callback HTTP {}", r.status()),
                Err(e) => last = format!("callback request failed: {e}"),
            }
        }
        Err(PostOutcome::Failed(last))
    }

    /// Secrets to sign a webhook delivery with: the stored secret, plus the
    /// previous one inside the rotation window.
    fn webhook_signing_secrets(&self, subscriber: &Subscriber) -> KResult<Vec<Vec<u8>>> {
        let (cur, prev, prev_exp) =
            Self::stored_webhook_secrets(&self.db.conn(), &subscriber.label)?;
        let Some(cur) = cur else {
            return Err(KnockError::Delivery(
                "webhook subscriber has no signing secret".into(),
            ));
        };
        let key = signing_label(
            &subscriber.label,
            &subscriber.registration_id,
            subscriber.expires_at,
        );
        let mut out = vec![decode_secret(&self.resolve_stored_secret(&key, &cur)?)];
        if let (Some(prev), Some(exp)) = (prev, prev_exp)
            && exp > self.now()
        {
            out.push(decode_secret(&self.resolve_stored_secret(&key, &prev)?));
        }
        Ok(out)
    }

    /// MCP Events secrets were strict-validated at subscribe time; read
    /// them back through the same strict path (no raw fallback).
    fn read_stored_secret(&self, reference: &str) -> KResult<Vec<u8>> {
        validate_credential_ref(reference).map_err(|e| KnockError::Invalid(e.to_string()))?;
        let raw = std::fs::read_to_string(self.secret_store_dir.join(reference))
            .map_err(|_| KnockError::Delivery("stored events signing secret missing".into()))?;
        decode_whsec_secret(raw.trim())
            .map_err(|_| KnockError::Delivery("stored events signing secret invalid".into()))
    }

    fn write_stored_secret(&self, reference: &str, secret: &str) -> KResult<()> {
        validate_credential_ref(reference).map_err(|e| KnockError::Invalid(e.to_string()))?;
        let path = self.secret_store_dir.join(reference);
        std::fs::write(&path, secret).map_err(|e| KnockError::Delivery(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    // ---- MCP Events ----

    /// `events/list`: the generic catalog, filtered by scope. Subscriber
    /// ownership and backend are checked when binding a subscription.
    /// `cursor` is accepted and ignored (the full list always fits
    /// one page, `nextCursor: null`).
    pub fn events_list(
        &self,
        _principal: &str,
        _client_id: Option<&str>,
        _admin: bool,
        has_scope: &(dyn Fn(&str) -> bool + Sync),
        params: &Value,
        server_filter_values: &[String],
    ) -> KResult<Value> {
        match params.get("cursor") {
            None | Some(Value::Null) | Some(Value::String(_)) => {}
            Some(_) => return invalid("cursor must be a string or null"),
        }
        require_any_event_scope(has_scope)?;
        let events = catalog_events(event_catalog(), server_filter_values, has_scope);
        Ok(json!({"events": events, "nextCursor": Value::Null}))
    }

    /// `events/subscribe` params:
    /// `{"name":"knock.message","arguments":{"label":"dot"},
    ///   "delivery":{"mode":"webhook","url":"https://…","secret":"whsec_…"},
    ///   "cursor":null,"ttlMs":…}`.
    /// Verifies label ownership, verifies the callback with a signed
    /// single-use challenge (cached per principal+URL+secret), then
    /// persists the subscription. The subscription ID is deterministic in
    /// principal+URL+event+arguments, so re-subscribing the same identity
    /// is idempotent: it updates the existing subscription (including
    /// secret replacement, dual-signed for a rotation window) and returns
    /// the same ID. The signing secret is written to a 0600 file; only its
    /// credential_ref is stored in SQLite. Never logged or returned.
    pub async fn events_subscribe(
        &self,
        principal: &str,
        client_id: Option<&str>,
        admin: bool,
        has_scope: &(dyn Fn(&str) -> bool + Sync),
        params: &Value,
        server_filter_values: &[String],
    ) -> KResult<Value> {
        require_any_event_scope(has_scope)?;
        let (event, value, callback_url, signing_secret) = parse_subscribe_params(params)?;
        require_event_scope(event, has_scope)?;
        // Binding rule per ownership: label-owned types bind to the
        // caller's own mcp-events subscriber; server-filter types bind
        // to one of the values the hosting module supplied (phase 2:
        // pinned OpenBot hosts) and store under a namespaced key.
        let (label, registration) = match event.ownership {
            EventOwnership::SubscriberLabel => {
                validate_label(&value)?;
                let subscriber = self
                    .get_subscriber(&value)?
                    .ok_or_else(|| KnockError::NotFound(format!("no subscriber {value}")))?;
                if !is_owner(&subscriber, principal, client_id) && !admin {
                    return Err(KnockError::Forbidden(format!(
                        "label {value} is owned by another principal or client"
                    )));
                }
                if subscriber.backend != BACKEND_MCP_EVENTS {
                    return invalid(format!(
                        "subscriber {value} uses backend {}, not {BACKEND_MCP_EVENTS}",
                        subscriber.backend
                    ));
                }
                (value.clone(), Some(subscriber))
            }
            EventOwnership::ServerFilter => {
                validate_filter_value(&value)?;
                if !server_filter_values.iter().any(|v| v == &value) {
                    return Err(KnockError::NotFound(format!(
                        "no selectable {} {value}",
                        event.filter_argument
                    )));
                }
                (subscription_storage_key(event, &value), None)
            }
        };
        validate_endpoint_url(&callback_url, &self.db.active_callback_ranges())?;
        let secret_bytes = decode_whsec_secret(&signing_secret)?;
        let now = self.now();
        // ttlMs: omitted = server default, null = no expiry, provided =
        // grant no more than asked (60s floor, 30d cap).
        let expires_at: Option<i64> = match params.get("ttlMs") {
            None => Some(now + DEFAULT_SUBSCRIPTION_TTL_SECS),
            Some(Value::Null) => None,
            Some(v) => {
                let ttl_ms = v
                    .as_i64()
                    .filter(|ms| *ms > 0)
                    .or_else(|| {
                        v.as_f64()
                            .filter(|ms| ms.is_finite() && *ms > 0.0)
                            .map(|ms| ms.ceil() as i64)
                    })
                    .ok_or_else(|| {
                        KnockError::Invalid("ttlMs must be a positive number or null".into())
                    })?;
                let ttl_secs = ttl_ms.saturating_add(999) / 1000;
                Some(now + ttl_secs.clamp(MIN_SUBSCRIPTION_TTL_SECS, MAX_SUBSCRIPTION_TTL_SECS))
            }
        };
        match params.get("cursor") {
            None | Some(Value::Null) | Some(Value::String(_)) => {}
            Some(_) => return invalid("cursor must be a string or null"),
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let id = subscription_id(principal, &callback_url, event.name, &arguments);

        // Callback challenge, unless this principal+URL+secret verified
        // recently. A changed secret always re-verifies.
        let cache_key = format!(
            "{principal}|{callback_url}|{}",
            hex(&Sha256::digest(&secret_bytes))
        );
        let cached = {
            let mut cache = self.verified_callbacks.lock().unwrap();
            cache.retain(|_, at| at.elapsed() < Duration::from_secs(VERIFICATION_CACHE_SECS));
            cache.contains_key(&cache_key)
        };
        if !cached {
            self.verify_callback(&callback_url, &secret_bytes, &id)
                .await?;
            let mut cache = self.verified_callbacks.lock().unwrap();
            cache.retain(|_, at| at.elapsed() < Duration::from_secs(VERIFICATION_CACHE_SECS));
            if cache.len() < VERIFICATION_CACHE_MAX {
                cache.insert(cache_key, Instant::now());
            }
        }

        // The challenge awaits a remote server. Recheck owner, backend,
        // lifetime and generation under the same write lock as the upsert.
        let mut conn = self.db.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.now();
        let mut refresh_before = expires_at;
        if let Some(original) = registration {
            let current = Self::subscriber_on(&tx, &label, now)?
                .filter(|s| {
                    s.registration_id == original.registration_id && s.backend == BACKEND_MCP_EVENTS
                })
                .ok_or_else(|| KnockError::NotFound(format!("registration ended for {label}")))?;
            require_owner(&current, principal, client_id, admin)?;
            // The label may be renewed independently. Report the earliest
            // deadline while retaining the requested event lifetime.
            refresh_before = expires_at.into_iter().chain(current.expires_at).min();
        }
        // Persist (upsert on the deterministic ID). Secret replacement
        // keeps the previous secret dual-signing for the rotation window.
        let credential_ref = format!("{id}.secret");
        let prev_credential_ref = format!("{id}.prev.secret");
        let existing = Self::events_subscription(&tx, &id)?;
        let (prev_ref, prev_expires) = match &existing {
            Some(prev) => {
                let old_raw =
                    std::fs::read_to_string(self.secret_store_dir.join(&prev.credential_ref))
                        .unwrap_or_default();
                if !old_raw.is_empty() && old_raw.trim() != signing_secret {
                    self.write_stored_secret(&prev_credential_ref, old_raw.trim())?;
                    (
                        Some(prev_credential_ref.clone()),
                        Some(now + SECRET_ROTATION_WINDOW_SECS),
                    )
                } else {
                    (
                        prev.prev_credential_ref.clone(),
                        prev.prev_secret_expires_at,
                    )
                }
            }
            None => (None, None),
        };
        self.write_stored_secret(&credential_ref, &signing_secret)?;
        tx.execute(
                "INSERT INTO knock_events_subscriptions(id,label,owner_principal,callback_url,credential_ref,prev_credential_ref,prev_secret_expires_at,expires_at,created_at) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) \
                 ON CONFLICT(id) DO UPDATE SET label=excluded.label, \
                   owner_principal=excluded.owner_principal, \
                   callback_url=excluded.callback_url, \
                   credential_ref=excluded.credential_ref, \
                   prev_credential_ref=excluded.prev_credential_ref, \
                   prev_secret_expires_at=excluded.prev_secret_expires_at, \
                   expires_at=excluded.expires_at",
                params![
                    id,
                    label,
                    principal,
                    callback_url,
                    credential_ref,
                    prev_ref,
                    prev_expires,
                    expires_at,
                    now
                ],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        tx.commit()?;
        Ok(json!({
            "id": id,
            "refreshBefore": refresh_before.map(iso8601_utc),
            "cursor": Value::Null,
            "truncated": false,
        }))
    }

    /// Signed single-use callback challenge: POST
    /// `{"type":"verification","challenge":"…"}`; the callback must answer
    /// 2xx echoing `{"challenge":"…"}` (constant-time compare). Failures
    /// are -32015 with a categorized `data.reason`.
    async fn verify_callback(
        &self,
        callback_url: &str,
        secret_bytes: &[u8],
        subscription_id: &str,
    ) -> KResult<()> {
        let challenge_err = |reason: &str, message: String| KnockError::Challenge {
            reason: reason.to_string(),
            message,
        };
        let parsed = url::Url::parse(callback_url)
            .map_err(|_| KnockError::Invalid("callback url invalid".into()))?;
        // SSRF: resolve + refuse non-public + pin, same as delivery.
        // Policy refusal is invalid_params; a host that does not resolve
        // is a challenge failure (-32015, reason unreachable).
        let addrs = resolve_callback(&parsed, &self.db.active_callback_ranges())
            .await
            .map_err(|e| match e {
                KnockError::Delivery(m) => challenge_err("unreachable", m),
                other => other,
            })?;
        let client = pinned_client(&parsed, &addrs)?;
        let challenge = random_token(32);
        let body = stoa_wire::challenge_body(&challenge);
        let ts = now_secs();
        let webhook_id = format!("evt_{}", random_token(18));
        let resp = client
            .post(callback_url)
            .timeout(Duration::from_secs(10))
            .header("content-type", "application/json")
            .header("webhook-id", &webhook_id)
            .header("webhook-timestamp", ts.to_string())
            .header(
                "webhook-signature",
                sign(secret_bytes, &webhook_id, ts, &body),
            )
            .header("x-mcp-subscription-id", subscription_id)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                let reason = if e.is_timeout() {
                    "timeout"
                } else if e.is_connect() {
                    "unreachable"
                } else {
                    "challenge_failed"
                };
                challenge_err(reason, format!("callback challenge request failed: {e}"))
            })?;
        if !resp.status().is_success() {
            return Err(challenge_err(
                "challenge_failed",
                format!("callback challenge HTTP {}", resp.status()),
            ));
        }
        let bytes = resp.bytes().await.map_err(|e| {
            let reason = if e.is_timeout() {
                "timeout"
            } else {
                "challenge_failed"
            };
            challenge_err(
                reason,
                format!("callback challenge response unreadable: {e}"),
            )
        })?;
        if bytes.len() > 64 * 1024 {
            return Err(challenge_err(
                "challenge_failed",
                "callback challenge response too large".into(),
            ));
        }
        let echo: Value = serde_json::from_slice(&bytes).map_err(|_| {
            challenge_err(
                "challenge_failed",
                "callback challenge response not JSON".into(),
            )
        })?;
        let echoed = echo
            .get("challenge")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !ct_eq(echoed, &challenge) {
            return Err(challenge_err(
                "challenge_failed",
                "callback challenge echo mismatch".into(),
            ));
        }
        Ok(())
    }

    /// `events/unsubscribe` params:
    /// `{"name":"knock.message","arguments":{"label":"dot"},
    ///   "delivery":{"mode":"webhook","url":"https://…"}}` → `{}`.
    /// Idempotent: an absent subscription is success. A subscription that
    /// exists under another principal is forbidden (admin excepted).
    pub fn events_unsubscribe(
        &self,
        principal: &str,
        admin: bool,
        has_scope: &(dyn Fn(&str) -> bool + Sync),
        params: &Value,
    ) -> KResult<Value> {
        require_any_event_scope(has_scope)?;
        let (event, value, callback_url) = parse_unsubscribe_params(params)?;
        require_event_scope(event, has_scope)?;
        let label = match event.ownership {
            EventOwnership::SubscriberLabel => {
                validate_label(&value)?;
                value.clone()
            }
            EventOwnership::ServerFilter => {
                validate_filter_value(&value)?;
                subscription_storage_key(event, &value)
            }
        };
        validate_endpoint_url(&callback_url, &self.db.active_callback_ranges())?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let id = subscription_id(principal, &callback_url, event.name, &arguments);
        self.purge_expired()?;
        if Self::events_subscription(&self.db.conn(), &id)?.is_some() {
            self.delete_events_subscription(&id, None)?;
            return Ok(json!({}));
        }
        if let Some(other) = self.events_subscription_by_label_url(&label, &callback_url)? {
            if admin {
                self.delete_events_subscription(&other.id, None)?;
                return Ok(json!({}));
            }
            return Err(KnockError::Forbidden(
                "subscription owned by another principal".into(),
            ));
        }
        Ok(json!({}))
    }

    fn events_subscription(conn: &Connection, id: &str) -> KResult<Option<EventsSubscription>> {
        let row = conn
            .query_row(
                "SELECT id,label,owner_principal,callback_url,credential_ref,prev_credential_ref,prev_secret_expires_at,expires_at \
                 FROM knock_events_subscriptions WHERE id=?1",
                params![id],
                subscription_row,
            )
            .optional()
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(row)
    }

    fn events_subscription_by_label_url(
        &self,
        label: &str,
        callback_url: &str,
    ) -> KResult<Option<EventsSubscription>> {
        let conn = self.db.conn();
        let row = conn
            .query_row(
                "SELECT id,label,owner_principal,callback_url,credential_ref,prev_credential_ref,prev_secret_expires_at,expires_at \
                 FROM knock_events_subscriptions WHERE label=?1 AND callback_url=?2",
                params![label, callback_url],
                subscription_row,
            )
            .optional()
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(row)
    }

    fn events_subscriptions_for(&self, label: &str) -> KResult<Vec<EventsSubscription>> {
        let conn = self.db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id,label,owner_principal,callback_url,credential_ref,prev_credential_ref,prev_secret_expires_at,expires_at \
                 FROM knock_events_subscriptions WHERE label=?1",
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let rows = stmt
            .query_map(params![label], subscription_row)
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KnockError::Delivery(e.to_string()))?);
        }
        Ok(out)
    }

    fn delete_events_subscription(&self, id: &str, subscriber: Option<&Subscriber>) -> KResult<()> {
        let mut conn = self.db.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(s) = subscriber {
            Self::require_current(&tx, s, self.now())?;
        }
        if let Some(sub) = Self::events_subscription(&tx, id)? {
            let _ = std::fs::remove_file(self.secret_store_dir.join(&sub.credential_ref));
            if let Some(prev) = &sub.prev_credential_ref {
                let _ = std::fs::remove_file(self.secret_store_dir.join(prev));
            }
        }
        tx.execute(
            "DELETE FROM knock_events_subscriptions WHERE id=?1",
            params![id],
        )
        .map_err(|e| KnockError::Delivery(e.to_string()))?;
        tx.commit()?;
        Ok(())
    }
}

fn subscription_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventsSubscription> {
    Ok(EventsSubscription {
        id: r.get(0)?,
        label: r.get(1)?,
        owner_principal: r.get(2)?,
        callback_url: r.get(3)?,
        credential_ref: r.get(4)?,
        prev_credential_ref: r.get(5)?,
        prev_secret_expires_at: r.get(6)?,
        expires_at: r.get(7)?,
    })
}

/// Deterministic subscription identity: principal + callback URL + event
/// name + canonical arguments (serde_json maps serialize key-sorted).
/// JSON-array framing keeps field boundaries unambiguous.
fn subscription_id(principal: &str, callback_url: &str, name: &str, arguments: &Value) -> String {
    let framed = serde_json::to_string(&json!([principal, callback_url, name, arguments]))
        .unwrap_or_default();
    format!("sub_{}", &sha256_hex(&framed)[..32])
}

/// Surface entry rule, preserving the pre-catalog behaviour: a
/// caller holding no catalog event scope at all is refused before
/// any per-type check.
fn require_any_event_scope(has_scope: &(dyn Fn(&str) -> bool + Sync)) -> KResult<()> {
    match event_catalog().iter().find(|e| has_scope(e.required_scope)) {
        Some(_) => Ok(()),
        None => Err(KnockError::InsufficientScope(
            event_catalog()[0].required_scope,
        )),
    }
}

fn require_event_scope(
    event: &EventType,
    has_scope: &(dyn Fn(&str) -> bool + Sync),
) -> KResult<()> {
    if has_scope(event.required_scope) {
        Ok(())
    } else {
        Err(KnockError::InsufficientScope(event.required_scope))
    }
}

fn parse_event_type(params: &Value) -> KResult<&'static EventType> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    lookup_event(event_catalog(), name)
}

/// The type's single filter argument (v1: `label` for knock.message).
/// Ownership of the named value is checked by the caller per
/// `event.ownership`.
fn parse_filter_argument(params: &Value, event: &EventType) -> KResult<String> {
    let arguments = params
        .get("arguments")
        .and_then(|v| v.as_object())
        .ok_or_else(|| KnockError::Invalid("arguments object required".into()))?;
    if arguments.keys().any(|k| k != event.filter_argument) {
        return invalid(format!(
            "arguments must contain only {}",
            event.filter_argument
        ));
    }
    arguments
        .get(event.filter_argument)
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| KnockError::Invalid(format!("arguments.{} required", event.filter_argument)))
}

fn parse_delivery(params: &Value) -> KResult<(String, Option<String>)> {
    let delivery = params
        .get("delivery")
        .and_then(|v| v.as_object())
        .ok_or_else(|| KnockError::Invalid("delivery object required".into()))?;
    let mode = delivery
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if mode != "webhook" {
        return invalid(format!("unsupported delivery mode {mode}"));
    }
    let url = delivery
        .get("url")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| KnockError::Invalid("delivery.url required".into()))?;
    let secret = delivery
        .get("secret")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok((url, secret))
}

fn parse_subscribe_params(params: &Value) -> KResult<(&'static EventType, String, String, String)> {
    let event = parse_event_type(params)?;
    let label = parse_filter_argument(params, event)?;
    let (url, secret) = parse_delivery(params)?;
    let secret = secret.ok_or_else(|| KnockError::Invalid("delivery.secret required".into()))?;
    Ok((event, label, url, secret))
}

fn parse_unsubscribe_params(params: &Value) -> KResult<(&'static EventType, String, String)> {
    let event = parse_event_type(params)?;
    let label = parse_filter_argument(params, event)?;
    let (url, _) = parse_delivery(params)?;
    Ok((event, label, url))
}

/// JSON Schema for the knock envelope, advertised as `payloadSchema`.
fn envelope_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "to": {"type": "string", "description": "Subscriber label the knock is addressed to"},
            "from": {
                "type": "object",
                "description": "Self-describing sender address",
                "properties": {"kind": {"type": "string"}},
                "required": ["kind"],
                "additionalProperties": true
            },
            "reply": {
                "type": "object",
                "description": "Return address; replying is knocking back to it",
                "properties": {"via": {"type": "string"}},
                "required": ["via"],
                "additionalProperties": true
            },
            "correlation_id": {"type": "string"},
            "message": {"type": "string", "description": "Untrusted inbound text: it wakes, it does not command"},
            "hop_count": {"type": "integer", "minimum": 0}
        },
        "required": ["to", "from", "correlation_id", "message"],
        "additionalProperties": false
    })
}

enum PostOutcome {
    Gone,
    Failed(String),
}

/// MCP Events delivery body. `webhook-id` header carries the same
/// `eventId`; retries keep both stable.
fn mcp_events_body(envelope: &Envelope) -> Vec<u8> {
    stoa_wire::delivery_body(envelope, &iso8601_utc(now_secs()))
}

/// Generic-webhook delivery body (unchanged prototype shape).
fn event_body(envelope: &Envelope) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": EVENT_KNOCK_MESSAGE,
        "id": envelope.event_id(),
        "created_at": now_secs(),
        "data": envelope,
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_webhooks_known_answer() {
        // Published Standard Webhooks example vector.
        let secret = decode_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
        let sig = sign(
            &secret,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1614265330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn envelope_validation() {
        let base = Envelope {
            to: "alice".into(),
            from: json!({"kind": "opencode-session", "server": "srv1", "session_id": "ses_1"}),
            reply: Some(json!({"via": "stoa", "server": "srv1", "session_id": "ses_1"})),
            correlation_id: "c1".into(),
            message: "done".into(),
            hop_count: 0,
        };
        assert!(base.validate(8).is_ok());
        let mut hop = base.clone();
        hop.hop_count = 9;
        assert_eq!(
            KnockError::from(hop.validate(8).unwrap_err()).kind(),
            "invalid_params"
        );
        let mut no_kind = base.clone();
        no_kind.from = json!({"server": "srv1"});
        assert!(no_kind.validate(8).is_err());
        let mut bad_reply = base.clone();
        bad_reply.reply = Some(json!({"address": "x"}));
        assert!(bad_reply.validate(8).is_err());
        let mut empty = base.clone();
        empty.message = String::new();
        assert!(empty.validate(8).is_err());
        // Event ID stable for same correlation+label, differs per label.
        assert_eq!(base.event_id(), base.clone().event_id());
        let mut other = base.clone();
        other.to = "bob".into();
        assert_ne!(base.event_id(), other.event_id());
    }

    #[test]
    fn whsec_secret_strict() {
        assert_eq!(
            decode_whsec_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
                .unwrap()
                .len(),
            24
        );
        // Raw fallback, bad base64, url-safe alphabet, wrong length,
        // non-canonical padding: all rejected on the MCP Events path.
        assert!(decode_whsec_secret("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").is_err());
        assert!(decode_whsec_secret("whsec_!!!not-base64!!!").is_err());
        assert!(decode_whsec_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS-").is_err());
        assert!(decode_whsec_secret("whsec_aGk=").is_err()); // 2 bytes
        assert!(decode_whsec_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw==").is_err());
        let sixty_five = format!("whsec_{}", B64.encode([7u8; 65]));
        assert!(decode_whsec_secret(&sixty_five).is_err());
        let sixty_four = format!("whsec_{}", B64.encode([7u8; 64]));
        assert!(decode_whsec_secret(&sixty_four).is_ok());
    }

    #[test]
    fn public_ip_policy() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2002:7f00:0001::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public_ip("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn subscription_id_deterministic() {
        let a = subscription_id(
            "iss|alice",
            "https://x.example/hook",
            "knock.message",
            &json!({"label": "dot"}),
        );
        let b = subscription_id(
            "iss|alice",
            "https://x.example/hook",
            "knock.message",
            &json!({"label": "dot"}),
        );
        assert_eq!(a, b);
        let c = subscription_id(
            "iss|bob",
            "https://x.example/hook",
            "knock.message",
            &json!({"label": "dot"}),
        );
        assert_ne!(a, c);
        let d = subscription_id(
            "iss|alice",
            "https://y.example/hook",
            "knock.message",
            &json!({"label": "dot"}),
        );
        assert_ne!(a, d);
    }

    #[test]
    fn knock_discovery_is_independent_of_registered_labels() {
        let (svc, dir) = binding_service();
        let discover = || {
            let result = svc
                .events_list(
                    "alice",
                    Some("client"),
                    false,
                    &|s| s == crate::auth::SCOPE_KNOCK_SEND,
                    &json!({}),
                    &[],
                )
                .unwrap();
            assert_eq!(result["events"][0]["name"], EVENT_KNOCK_MESSAGE, "{result}");
            result["events"][0]["inputSchema"].clone()
        };
        let schema = discover();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["label"]));
        assert_eq!(schema["additionalProperties"], false);
        let label = &schema["properties"]["label"];
        assert_eq!(label["type"], "string");
        assert!(label.get("enum").is_none());
        let pattern = regex_automata::meta::Regex::new(label["pattern"].as_str().unwrap()).unwrap();
        for byte in 0..=127u8 {
            let s = format!("a{}b", char::from(byte));
            assert_eq!(pattern.is_match(&s), validate_label(&s).is_ok(), "{s:?}");
        }
        for s in ["", "-", "à", "bad\n", &"a".repeat(64), &"b".repeat(65)] {
            assert_eq!(pattern.is_match(s), validate_label(s).is_ok(), "{s:?}");
        }
        for (label, backend) in [("one", BACKEND_MCP_EVENTS), ("two", BACKEND_INBOX)] {
            svc.register_subscriber(
                "alice",
                Some("client"),
                false,
                label,
                backend,
                None,
                None,
                false,
            )
            .unwrap();
            assert_eq!(discover(), schema);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn subscription_rejects_other_clients_of_the_same_principal() {
        let (svc, dir) = binding_service();
        svc.register_subscriber(
            "alice",
            Some("client-a"),
            false,
            "private",
            BACKEND_MCP_EVENTS,
            None,
            None,
            false,
        )
        .unwrap();
        let request = json!({
            "name": EVENT_KNOCK_MESSAGE, "arguments": {"label": "private"},
            "delivery": {"mode": "webhook", "url": "invalid-callback", "secret": new_whsec()}
        });
        for other in [Some("client-b"), None] {
            let err = svc
                .events_subscribe(
                    "alice",
                    other,
                    false,
                    &|s| s == crate::auth::SCOPE_KNOCK_SEND,
                    &request,
                    &[],
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), "forbidden");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn event_catalog_is_generic() {
        // Full catalog: knock.message plus the phase-2 OpenBot
        // channel type, registered through the same machinery.
        let catalog = event_catalog();
        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog[0].name, EVENT_KNOCK_MESSAGE);
        assert_eq!(catalog[0].required_scope, crate::auth::SCOPE_KNOCK_SEND);
        assert_eq!(catalog[0].ownership, EventOwnership::SubscriberLabel);
        assert_eq!(catalog[1].name, EVENT_OPENBOT_CHANNEL_CHANGED);
        assert_eq!(catalog[1].required_scope, crate::auth::SCOPE_OPENBOT);
        assert_eq!(catalog[1].ownership, EventOwnership::ServerFilter);
        assert_eq!(catalog[1].filter_argument, "hostId");
        assert!(lookup_event(catalog, "nope.event").is_err());

        // A further type registers as a plain catalog entry (test-only)
        // and flows through the same list/scope/ownership machinery.
        fn dummy_payload() -> Value {
            json!({"type": "object"})
        }
        let dummy = EventType {
            name: "dummy.event",
            description: "test-only second type",
            required_scope: "dummy.scope",
            ownership: EventOwnership::SubscriberLabel,
            filter_argument: "label",
            input_schema: knock_label_input_schema,
            payload_schema: dummy_payload,
        };
        let two = [catalog[0], dummy];
        // Both scopes held: both types discoverable before registration.
        let events = catalog_events(&two, &[], &|_| true);
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["name"], "dummy.event");
        assert_eq!(events[1]["delivery"], json!(["webhook"]));

        // Per-type scope rule: knock.send alone hides dummy.event.
        let events = catalog_events(&two, &[], &|scope| scope == crate::auth::SCOPE_KNOCK_SEND);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["name"], EVENT_KNOCK_MESSAGE);
        assert_eq!(
            require_event_scope(&dummy, &|_| false).unwrap_err().kind(),
            "insufficient_scope"
        );

        assert!(catalog_events(&two, &[], &|_| false).is_empty());
        assert_eq!(
            lookup_event(&two, "dummy.event").unwrap().name,
            "dummy.event"
        );

        // ServerFilter rule (openbot entry): discoverable
        // only with the openbot scope AND a selectable host value;
        // its input schema enumerates hosts, not labels; storage keys
        // are namespaced so a host id can never alias a label.
        let hosts = vec!["ubuntu7".to_string()];
        let events = catalog_events(catalog, &hosts, &|scope| {
            scope == crate::auth::SCOPE_OPENBOT
        });
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["name"], EVENT_OPENBOT_CHANNEL_CHANGED);
        assert_eq!(
            events[0]["inputSchema"]["properties"]["hostId"]["enum"],
            json!(["ubuntu7"])
        );
        assert!(
            catalog_events(catalog, &[], &|scope| scope == crate::auth::SCOPE_OPENBOT).is_empty()
        );
        assert_eq!(
            subscription_storage_key(&catalog[1], "ubuntu7"),
            "openbot.channel_changed:ubuntu7"
        );
        assert_eq!(subscription_storage_key(&catalog[0], "dot"), "dot");
        assert!(validate_filter_value("ubuntu7").is_ok());
        assert!(validate_filter_value("bad host!").is_err());
        assert!(validate_filter_value("").is_err());
    }

    #[test]
    fn endpoint_url_policy() {
        let v = |u: &str| validate_endpoint_url(u, &[]);
        assert!(v("https://example.com/hook").is_ok());
        assert!(v("http://127.0.0.1:9999/hook").is_ok());
        assert!(v("http://[::1]:9999/hook").is_ok());
        // HTTPS to loopback passes the shape check; resolve_callback refuses it.
        assert!(v("https://127.0.0.1/hook").is_ok());
        assert!(v("http://example.com/hook").is_err());
        assert!(v("http://192.168.1.5/hook").is_err());
        assert!(v("https://user:pass@example.com/hook").is_err());
        assert!(v("not a url").is_err());
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    async fn resolve(url: &str, ranges: &[Cidr]) -> KResult<Vec<SocketAddr>> {
        resolve_callback(&url::Url::parse(url).unwrap(), ranges).await
    }

    #[tokio::test]
    async fn allowed_range_admits_private_targets_over_http_and_https() {
        let lan = cidrs(&["192.168.1.0/24"]);
        for u in ["http://192.168.1.5:8080/hook", "https://192.168.1.5/hook"] {
            let addrs = resolve(u, &lan).await.unwrap();
            assert_eq!(addrs.len(), 1, "{u}");
            assert_eq!(addrs[0].ip(), "192.168.1.5".parse::<IpAddr>().unwrap());
        }
        // Default (no ranges) stays strict for the same targets.
        assert!(resolve("http://192.168.1.5/hook", &[]).await.is_err());
        assert!(resolve("https://192.168.1.5/hook", &[]).await.is_err());
    }

    #[tokio::test]
    async fn disallowed_range_is_still_refused() {
        let lan = cidrs(&["192.168.1.0/24"]);
        for u in [
            "http://192.168.2.5/hook",
            "https://10.0.0.1/hook",
            "http://100.64.0.1/hook",
            "http://8.8.8.8/hook", // public over plain http is not a range match
        ] {
            assert!(resolve(u, &lan).await.is_err(), "{u}");
        }
        // Public https needs no range.
        assert!(resolve("https://8.8.8.8/hook", &lan).await.is_ok());
    }

    #[tokio::test]
    async fn metadata_and_link_local_are_never_allowed() {
        // Even a range an operator managed to store cannot open them.
        let wide = cidrs(&[
            "169.254.0.0/16",
            "fe80::/10",
            "100.64.0.0/10",
            "fd00:ec2::254",
        ]);
        for u in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/",
            "http://[fe80::1]/hook",
            "http://100.100.100.200/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:169.254.169.254]/",
        ] {
            assert!(resolve(u, &wide).await.is_err(), "{u}");
        }
        // The rest of the CGNAT block was allowed by that same list.
        assert!(resolve("http://100.64.0.1/hook", &wide).await.is_ok());
    }

    #[tokio::test]
    async fn every_resolved_address_must_pass_and_is_the_one_pinned() {
        // `localhost` answers with loopback addresses only. With https and
        // no range they are refused; with only part of the answer allowed the
        // whole name is refused (a rebinding answer mixing allowed and
        // disallowed addresses never passes).
        assert!(resolve("https://localhost:9/hook", &[]).await.is_err());
        let both = cidrs(&["127.0.0.0/8", "::1/128"]);
        let addrs = resolve("https://localhost:9/hook", &both).await.unwrap();
        assert!(!addrs.is_empty());
        assert!(
            addrs
                .iter()
                .all(|a| both.iter().any(|r| r.contains(a.ip())))
        );
        let ips: Vec<IpAddr> = ["192.168.1.5", "10.9.9.9"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let lan = cidrs(&["192.168.1.0/24"]);
        assert!(callback_addr_allowed(ips[0], true, false, &lan));
        assert!(!callback_addr_allowed(ips[1], true, false, &lan));
        // The client built from the validated answer dials only those
        // addresses (redirects off, host pinned): see pinned_client.
        let url = url::Url::parse("https://localhost:9/hook").unwrap();
        assert!(pinned_client(&url, &addrs).is_ok());
    }

    // ---- label ownership binds principal + client_id ----

    fn binding_service() -> (Arc<KnockService>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "knock-binding-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let svc = KnockService::new(
            Arc::new(Db::open_memory().unwrap()),
            dir.clone(),
            KnockSettings::default(),
        )
        .unwrap();
        (svc, dir)
    }

    fn store_inbox(svc: &KnockService, label: &str, event_id: &str) {
        svc.db
            .conn()
            .execute(
                "INSERT INTO knock_inbox(event_id,label,envelope,received_at) \
                 VALUES(?1,?2,'{}',1)",
                params![event_id, label],
            )
            .unwrap();
    }

    #[test]
    fn delivery_diagnostics_respect_client_ownership_and_registration_lifetime() {
        let (svc, dir) = binding_service();
        let principal = "user";
        let client = Some("owner");
        let register = || {
            svc.register_subscriber(
                principal,
                client,
                false,
                "alpha",
                BACKEND_INBOX,
                None,
                None,
                false,
            )
            .unwrap()
            .subscriber
        };
        let original = register();
        let inspect = |caller| {
            svc.list_subscribers_for(principal, caller, false)
                .unwrap()
                .remove(0)
        };
        assert_eq!(inspect(client).get("last_delivery"), Some(&Value::Null));
        svc.record_delivery(&original, true).unwrap();
        assert_eq!(inspect(client)["last_delivery"]["outcome"], "inbox_stored");
        for other in [Some("other"), None] {
            assert!(inspect(other).get("last_delivery").is_none());
        }
        svc.unregister_subscriber(principal, client, false, "alpha")
            .unwrap();
        let _new_owner = register();
        // A callback may finish after removal and immediate reuse of the name.
        svc.record_delivery(&original, false).unwrap();
        assert_eq!(inspect(client).get("last_delivery"), Some(&Value::Null));
        for backend in [BACKEND_WEBHOOK, BACKEND_MCP_EVENTS] {
            assert_eq!(delivery_outcome(backend, true), "callback_accepted");
            assert_eq!(delivery_outcome(backend, false), "failed");
        }
        assert_eq!(delivery_outcome(BACKEND_INBOX, false), "failed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn delayed_gone_response_cannot_delete_a_reclaimed_subscription_or_its_keys() {
        let (svc, dir) = binding_service();
        let claim = || {
            svc.register_subscriber_with_ttl(
                "owner",
                Some("client"),
                false,
                "short",
                BACKEND_MCP_EVENTS,
                None,
                None,
                false,
                Some(300),
            )
            .unwrap()
            .subscriber
        };
        let old = claim();
        let id = subscription_id(
            "owner",
            "https://example.com/hook",
            "knock.message",
            &json!({"label":"short"}),
        );
        svc.db
            .conn()
            .execute(
                "UPDATE knock_subscribers SET expires_at=1 WHERE label='short'",
                [],
            )
            .unwrap();
        let current = claim();
        let key = format!("{id}.secret");
        let previous = format!("{id}.prev.secret");
        svc.write_stored_secret(&key, &new_whsec()).unwrap();
        svc.write_stored_secret(&previous, &new_whsec()).unwrap();
        svc.db.conn().execute(
            "INSERT INTO knock_events_subscriptions(id,label,owner_principal,callback_url,credential_ref,prev_credential_ref,created_at)
             VALUES(?1,'short','owner','https://example.com/hook',?2,?3,1)",
            params![id,key,previous],
        ).unwrap();
        // The same principal and arguments generate the same subscription
        // ID. A 410 from the old generation must leave both new files alone.
        assert!(svc.delete_events_subscription(&id, Some(&old)).is_err());
        assert!(
            KnockService::events_subscription(&svc.db.conn(), &id)
                .unwrap()
                .is_some()
        );
        assert!(dir.join(&key).exists() && dir.join(&previous).exists());
        svc.delete_events_subscription(&id, Some(&current)).unwrap();
        assert!(!dir.join(&key).exists() && !dir.join(&previous).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn temporary_registration_survives_restart_and_reclaim_is_isolated() {
        use std::sync::atomic::{AtomicI64, Ordering};

        let time = Arc::new(AtomicI64::new(1000));
        let (_, dir) = binding_service();
        let open = || {
            let db = Arc::new(Db::open(&dir.join("stoa.sqlite")).unwrap());
            let mut svc =
                KnockService::new(db, dir.join("secrets"), KnockSettings::default()).unwrap();
            let time = time.clone();
            Arc::get_mut(&mut svc).unwrap().clock = Arc::new(move || time.load(Ordering::SeqCst));
            svc
        };
        let svc = open();
        let owner = Some("client-a");
        let other = Some("client-b");
        let reg = svc
            .register_subscriber_with_ttl(
                "alice",
                owner,
                false,
                "short",
                "inbox",
                None,
                None,
                false,
                Some(30),
            )
            .unwrap()
            .subscriber;
        assert_eq!(reg.expires_at, Some(1030));
        svc.register_subscriber("alice", owner, false, "long", "inbox", None, None, false)
            .unwrap();
        assert!(
            svc.renew_subscriber("alice", other, false, "short", 60)
                .is_err()
        );
        assert!(
            svc.renew_subscriber("alice", owner, false, "short", 0)
                .is_err()
        );
        time.store(1029, Ordering::SeqCst);
        assert_eq!(
            svc.renew_subscriber("alice", owner, false, "short", 60)
                .unwrap(),
            1089
        );
        let update = svc
            .register_subscriber_with_ttl(
                "alice",
                owner,
                false,
                "short",
                "inbox",
                None,
                None,
                false,
                Some(500),
            )
            .unwrap()
            .subscriber;
        assert_eq!(update.registration_id, reg.registration_id);
        assert_eq!(update.expires_at, Some(1089));
        let msg = Envelope {
            to: "short".into(),
            from: json!({"kind":"opencode-session","server":"srv1","session_id":"ses_1"}),
            reply: None,
            correlation_id: "same".into(),
            message: "private".into(),
            hop_count: 0,
        };
        assert_eq!(svc.send("sender", &msg).await.unwrap().status, "delivered");
        drop(svc);
        time.store(1088, Ordering::SeqCst);
        let svc = open();
        assert_eq!(
            svc.get_subscriber("short").unwrap().unwrap().expires_at,
            Some(1089)
        );
        assert_eq!(
            svc.inbox_list("alice", owner, None, false, 10)
                .unwrap()
                .len(),
            1
        );
        time.store(1089, Ordering::SeqCst);
        assert!(
            svc.renew_subscriber("alice", owner, true, "short", 10)
                .is_err()
        );
        assert!(svc.send("sender", &msg).await.is_err());
        let listed = svc.list_subscribers().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["label"], "long");
        let replacement = svc
            .register_subscriber("bob", other, false, "short", "inbox", None, None, false)
            .unwrap()
            .subscriber;
        assert_ne!(replacement.registration_id, reg.registration_id);
        assert!(replacement.expires_at.is_none());
        assert!(svc.deliver(&reg, &msg).await.is_err());
        assert!(
            svc.inbox_list("bob", other, None, true, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(svc.send("sender", &msg).await.unwrap().status, "delivered");
        assert_eq!(
            svc.inbox_list("bob", other, None, false, 10).unwrap().len(),
            1
        );
        drop(svc);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn client_binding_isolates_same_principal_clients() {
        let (svc, dir) = binding_service();
        let p = "https://idp.example|user-1";
        let a = Some("client-a");
        let b = Some("client-b");
        svc.register_subscriber(p, a, false, "shared-inbox", "inbox", None, None, false)
            .unwrap();
        store_inbox(&svc, "shared-inbox", "evt-1");
        // Same principal, different client: no list (named or bulk), no
        // ack, no unregister, no re-register over the bound label.
        assert!(
            svc.inbox_list(p, b, Some("shared-inbox"), false, 20)
                .is_err()
        );
        assert!(svc.inbox_list(p, b, None, false, 20).unwrap().is_empty());
        assert_eq!(svc.inbox_ack(p, b, &["evt-1".to_string()]).unwrap(), 0);
        assert!(
            svc.unregister_subscriber(p, b, false, "shared-inbox")
                .is_err()
        );
        assert!(
            svc.register_subscriber(p, b, false, "shared-inbox", "inbox", None, None, false)
                .is_err()
        );
        // The registering client keeps full access; B's ack attempt left
        // the row unread.
        let msgs = svc
            .inbox_list(p, a, Some("shared-inbox"), false, 20)
            .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(svc.inbox_ack(p, a, &["evt-1".to_string()]).unwrap(), 1);
        assert!(
            svc.unregister_subscriber(p, a, false, "shared-inbox")
                .unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_unbound_label_binds_on_owner_reregister() {
        let (svc, dir) = binding_service();
        let p = "https://idp.example|user-1";
        let a = Some("client-a");
        let b = Some("client-b");
        // A label claimed before client binding existed carries no
        // client binding: both of the principal's clients can read it
        // (the pre-binding behaviour, kept so no label is orphaned).
        svc.register_subscriber(p, None, false, "legacy-inbox", "inbox", None, None, false)
            .unwrap();
        store_inbox(&svc, "legacy-inbox", "evt-legacy");
        assert_eq!(svc.inbox_list(p, a, None, false, 20).unwrap().len(), 1);
        assert_eq!(svc.inbox_list(p, b, None, false, 20).unwrap().len(), 1);
        // The owner re-registering from client A binds the label to A;
        // B loses it, A keeps it, and the stored mail survives.
        svc.register_subscriber(p, a, false, "legacy-inbox", "inbox", None, None, false)
            .unwrap();
        assert_eq!(svc.inbox_list(p, a, None, false, 20).unwrap().len(), 1);
        assert!(svc.inbox_list(p, b, None, false, 20).unwrap().is_empty());
        assert!(
            svc.inbox_list(p, b, Some("legacy-inbox"), false, 20)
                .is_err()
        );
        assert_eq!(svc.inbox_ack(p, b, &["evt-legacy".to_string()]).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_binding_keeps_other_principals_out() {
        let (svc, dir) = binding_service();
        let p = "https://idp.example|user-1";
        let q = "https://idp.example|user-2";
        svc.register_subscriber(
            p,
            Some("client-a"),
            false,
            "p-inbox",
            "inbox",
            None,
            None,
            false,
        )
        .unwrap();
        // Even presenting the owner's client_id, a different principal
        // owns nothing (the pre-binding isolation is unchanged).
        assert!(
            svc.register_subscriber(
                q,
                Some("client-a"),
                false,
                "p-inbox",
                "inbox",
                None,
                None,
                false
            )
            .is_err()
        );
        assert!(
            svc.unregister_subscriber(q, Some("client-a"), false, "p-inbox")
                .is_err()
        );
        assert!(
            svc.inbox_list(q, Some("client-a"), Some("p-inbox"), false, 20)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn webhook_service() -> (Arc<KnockService>, Arc<Db>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "knock-secrets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Arc::new(Db::open_memory().unwrap());
        let svc = KnockService::new(db.clone(), dir.clone(), KnockSettings::default()).unwrap();
        (svc, db, dir)
    }

    fn reg_webhook(
        svc: &KnockService,
        label: &str,
        secret: Option<&str>,
        rotate: bool,
    ) -> Registration {
        svc.register_subscriber(
            "p",
            None,
            false,
            label,
            "webhook",
            Some("https://example.com/hook"),
            secret,
            rotate,
        )
        .unwrap()
    }

    fn derived_service(db: Arc<Db>, key: &MasterKey) -> Arc<KnockService> {
        let dir = std::env::temp_dir().join(format!("knock-derived-{}", std::process::id()));
        KnockService::new(
            db,
            dir,
            KnockSettings {
                master_key: Some(key.clone()),
                ..KnockSettings::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn temporary_webhook_reclaims_get_new_derived_secrets() {
        let key = MasterKey::from_bytes(vec![7; 32]).unwrap();
        let svc = derived_service(Arc::new(Db::open_memory().unwrap()), &key);
        let claim = |principal| {
            svc.register_subscriber_with_ttl(
                principal,
                None,
                false,
                "short",
                "webhook",
                Some("https://example.com/hook"),
                None,
                false,
                Some(300),
            )
            .unwrap()
        };
        let first = claim("original");
        svc.db
            .conn()
            .execute(
                "UPDATE knock_subscribers SET expires_at=1 WHERE label='short'",
                [],
            )
            .unwrap();
        let second = claim("replacement");
        assert!(
            first.generated_secret != second.generated_secret,
            "secret reused after expiry"
        );
        assert_eq!(
            svc.webhook_signing_secrets(&second.subscriber).unwrap(),
            vec![decode_whsec_secret(second.generated_secret.as_deref().unwrap()).unwrap()]
        );
    }

    #[test]
    fn derived_webhook_secrets_follow_the_version() {
        let key = MasterKey::from_bytes(vec![7; 32]).unwrap();
        let db = Arc::new(Db::open_memory().unwrap());
        let svc = derived_service(db.clone(), &key);
        let a = reg_webhook(&svc, "a", None, false);
        let v1 = a.generated_secret.clone().unwrap();
        assert_eq!(v1, hardening::derive_webhook_secret(&key, "a", 1));
        assert_eq!(
            svc.webhook_signing_secrets(&a.subscriber).unwrap(),
            vec![decode_whsec_secret(&v1).unwrap()]
        );
        let b = reg_webhook(&svc, "b", None, false);
        assert_ne!(b.generated_secret.unwrap(), v1, "secrets differ per label");
        // Rotating the version changes the secret; the previous one still
        // signs inside the rotation window.
        let rotated = reg_webhook(&svc, "a", None, true);
        let v2 = rotated.generated_secret.clone().unwrap();
        assert_eq!(v2, hardening::derive_webhook_secret(&key, "a", 2));
        assert_ne!(v2, v1);
        assert_eq!(
            svc.webhook_signing_secrets(&rotated.subscriber).unwrap(),
            vec![
                decode_whsec_secret(&v2).unwrap(),
                decode_whsec_secret(&v1).unwrap()
            ]
        );
    }

    #[test]
    fn derived_secret_shown_at_subscribe_verifies_the_signed_delivery() {
        // A receiver holding only the secret shown at subscribe time verifies
        // what the server signs, before and after a rotation.
        let key = MasterKey::from_bytes(vec![7; 32]).unwrap();
        let svc = derived_service(Arc::new(Db::open_memory().unwrap()), &key);
        let first = reg_webhook(&svc, "a", None, false);
        let shown_v1 = decode_whsec_secret(&first.generated_secret.unwrap()).unwrap();
        let body = br#"{"x":1}"#;
        let keys = svc.webhook_signing_secrets(&first.subscriber).unwrap();
        let header = sign(&keys[0], "evt_1", 1_700_000_000, body);
        assert!(stoa_wire::verify(
            &shown_v1,
            "evt_1",
            1_700_000_000,
            body,
            &header
        ));
        assert!(!stoa_wire::verify(
            &shown_v1,
            "evt_1",
            1_700_000_000,
            b"{}",
            &header
        ));

        let rotated = reg_webhook(&svc, "a", None, true);
        let shown_v2 = decode_whsec_secret(&rotated.generated_secret.unwrap()).unwrap();
        let keys = svc.webhook_signing_secrets(&rotated.subscriber).unwrap();
        let header = keys
            .iter()
            .map(|k| sign(k, "evt_2", 1_700_000_000, body))
            .collect::<Vec<_>>()
            .join(" ");
        // The new secret verifies, and so does the old one in the window.
        assert!(stoa_wire::verify(
            &shown_v2,
            "evt_2",
            1_700_000_000,
            body,
            &header
        ));
        assert!(stoa_wire::verify(
            &shown_v1,
            "evt_2",
            1_700_000_000,
            body,
            &header
        ));
    }

    #[test]
    fn derived_rows_hold_a_version_not_a_secret() {
        let key = MasterKey::from_bytes(vec![7; 32]).unwrap();
        let db = Arc::new(Db::open_memory().unwrap());
        let svc = derived_service(db.clone(), &key);
        reg_webhook(&svc, "a", None, false);
        let stored: String = db
            .conn()
            .query_row(
                "SELECT signing_secret FROM knock_subscribers WHERE label='a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, "derived:1");
    }

    #[test]
    fn derived_secrets_fail_closed_without_the_master_key() {
        let key = MasterKey::from_bytes(vec![7; 32]).unwrap();
        let db = Arc::new(Db::open_memory().unwrap());
        let svc = derived_service(db.clone(), &key);
        let a = reg_webhook(&svc, "a", None, false);
        let plain =
            KnockService::new(db.clone(), std::env::temp_dir(), KnockSettings::default()).unwrap();
        assert!(plain.webhook_signing_secrets(&a.subscriber).is_err());
    }

    #[test]
    fn webhook_secrets_are_stored_per_subscriber_and_sign() {
        let (svc, _db, _dir) = webhook_service();
        let a = reg_webhook(&svc, "a", None, false);
        let b = reg_webhook(&svc, "b", None, false);
        let sa = a.generated_secret.clone().unwrap();
        let sb = b.generated_secret.clone().unwrap();
        assert_ne!(sa, sb);
        let keys_a = svc.webhook_signing_secrets(&a.subscriber).unwrap();
        let keys_b = svc.webhook_signing_secrets(&b.subscriber).unwrap();
        assert_eq!(keys_a, vec![decode_whsec_secret(&sa).unwrap()]);
        let body = br#"{"x":1}"#;
        let sig_a = sign(&keys_a[0], "evt_1", 1_700_000_000, body);
        let sig_b = sign(&keys_b[0], "evt_1", 1_700_000_000, body);
        assert_ne!(sig_a, sig_b);
        assert!(sig_a.starts_with("v1,"));
        // Keeping: re-register without a secret changes nothing and mints nothing.
        let again = reg_webhook(&svc, "a", None, false);
        assert!(again.generated_secret.is_none());
        assert_eq!(svc.webhook_signing_secrets(&a.subscriber).unwrap(), keys_a);
        // Secrets never appear in the discovery view or the Subscriber struct.
        let listed = serde_json::to_string(&svc.list_subscribers().unwrap()).unwrap();
        let sub = serde_json::to_string(&a.subscriber).unwrap();
        for text in [listed, sub] {
            assert!(
                !text.contains(&sa[6..]) && !text.contains(&sb[6..]),
                "{text}"
            );
        }
    }

    #[test]
    fn webhook_rotation_window_expires() {
        let (svc, db, _dir) = webhook_service();
        let first = reg_webhook(&svc, "r", None, false)
            .generated_secret
            .unwrap();
        let second = reg_webhook(&svc, "r", None, true).generated_secret.unwrap();
        let sub = svc.get_subscriber("r").unwrap().unwrap();
        let both = svc.webhook_signing_secrets(&sub).unwrap();
        assert_eq!(
            both,
            vec![
                decode_whsec_secret(&second).unwrap(),
                decode_whsec_secret(&first).unwrap()
            ]
        );
        db.conn()
            .execute(
                "UPDATE knock_subscribers SET prev_secret_expires_at=1 WHERE label='r'",
                [],
            )
            .unwrap();
        assert_eq!(
            svc.webhook_signing_secrets(&sub).unwrap(),
            vec![decode_whsec_secret(&second).unwrap()]
        );
    }
}
