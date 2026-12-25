//! The wire contract between the stoa server and knockd.
//!
//! Both sides depend on this crate and nothing else implements the envelope or
//! the signature, so they agree by construction. `tests/golden.json` pins the
//! exact bytes: changing a field name, the body shape or the signing input
//! fails a test here before it can drift between the two programs.
//!
//! Delivery is a [Standard Webhooks](https://www.standardwebhooks.com/) POST:
//! headers `webhook-id`, `webhook-timestamp` and `webhook-signature`
//! (space-separated `v1,<base64 HMAC-SHA256>` entries, several during secret
//! rotation) over `{id}.{timestamp}.{body}`.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const HEADER_ID: &str = "webhook-id";
pub const HEADER_TIMESTAMP: &str = "webhook-timestamp";
pub const HEADER_SIGNATURE: &str = "webhook-signature";
/// Receivers refuse a timestamp further than this from their clock.
pub const MAX_SKEW_SECS: i64 = 300;
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;
/// Name of the MCP Events event type a knock is delivered as.
pub const EVENT_KNOCK_MESSAGE: &str = "knock.message";

/// A violation of the wire contract, as a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for WireError {}

fn invalid<T>(m: impl Into<String>) -> Result<T, WireError> {
    Err(WireError(m.into()))
}

// ---------------------------------------------------------------- signing

fn mac_for(secret: &[u8], id: &str, timestamp: i64, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

/// Signature header value for one secret: `v1,<base64 HMAC-SHA256>`.
pub fn sign(secret: &[u8], id: &str, timestamp: i64, body: &[u8]) -> String {
    format!(
        "v1,{}",
        B64.encode(mac_for(secret, id, timestamp, body).finalize().into_bytes())
    )
}

/// Check a `webhook-signature` header value: any `v1,` entry that matches
/// passes (several are sent while a secret rotates). Constant-time per entry.
pub fn verify(secret: &[u8], id: &str, timestamp: i64, body: &[u8], header: &str) -> bool {
    header
        .split_whitespace()
        .filter_map(|p| p.strip_prefix("v1,"))
        .filter_map(|s| B64.decode(s).ok())
        .any(|sig| {
            mac_for(secret, id, timestamp, body)
                .verify_slice(&sig)
                .is_ok()
        })
}

/// Is `timestamp` within [`MAX_SKEW_SECS`] of `now` (both unix seconds)?
pub fn timestamp_fresh(now: i64, timestamp: i64) -> bool {
    (now - timestamp).abs() <= MAX_SKEW_SECS
}

/// Strict signing-secret decoding: exactly `whsec_<standard base64>` decoding
/// to 24-64 bytes with canonical encoding (re-encoding must round-trip, so
/// bad padding or pad bits are rejected). No raw-bytes fallback.
pub fn decode_whsec_secret(raw: &str) -> Result<Vec<u8>, WireError> {
    let Some(b64) = raw.strip_prefix("whsec_") else {
        return invalid("delivery.secret must be whsec_<base64 of 24-64 bytes>");
    };
    let Ok(bytes) = B64.decode(b64) else {
        return invalid("delivery.secret is not valid base64");
    };
    if B64.encode(&bytes) != b64 {
        return invalid("delivery.secret base64 is not canonical");
    }
    if !(24..=64).contains(&bytes.len()) {
        return invalid("delivery.secret must decode to 24-64 bytes");
    }
    Ok(bytes)
}

/// `whsec_` + standard base64 of the key bytes.
pub fn encode_whsec_secret(key: &[u8]) -> String {
    format!("whsec_{}", B64.encode(key))
}

// --------------------------------------------------------------- envelope

/// A label names a subscriber: 1-64 chars of `[A-Za-z0-9._-]`.
pub fn validate_label(label: &str) -> Result<(), WireError> {
    if label.is_empty()
        || label.len() > 64
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return invalid("label must be 1-64 chars of [A-Za-z0-9._-]");
    }
    Ok(())
}

/// The knock envelope, the whole protocol. `from`/`reply` are self-describing
/// addresses: an object with at least `kind` (from) / `via` (reply) plus
/// whatever fields that address shape needs (server + session_id, label...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub to: String,
    pub from: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Value>,
    pub correlation_id: String,
    pub message: String,
    #[serde(default)]
    pub hop_count: u32,
}

impl Envelope {
    pub fn validate(&self, max_hops: u32) -> Result<(), WireError> {
        validate_label(&self.to)?;
        if self.correlation_id.is_empty() || self.correlation_id.len() > 128 {
            return invalid("correlation_id must be 1-128 chars");
        }
        if self.message.is_empty() || self.message.len() > MAX_MESSAGE_BYTES {
            return invalid(format!("message must be 1-{MAX_MESSAGE_BYTES} bytes"));
        }
        let from_kind = self
            .from
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if from_kind.is_empty() {
            return invalid("from must be an object with a non-empty kind");
        }
        if let Some(reply) = &self.reply {
            let via = reply
                .get("via")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if via.is_empty() {
                return invalid("reply must be an object with a non-empty via");
            }
        }
        if self.hop_count > max_hops {
            return invalid(format!(
                "hop_count {} exceeds limit {max_hops} (reply loop?)",
                self.hop_count
            ));
        }
        Ok(())
    }

    /// Stable event/delivery ID: the same knock to the same label keeps one ID
    /// across retries and duplicate submissions.
    pub fn event_id(&self) -> String {
        let digest = Sha256::digest(format!("{}|{}", self.correlation_id, self.to));
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("evt_{}", &hex[..32])
    }
}

/// The MCP Events delivery body for a knock; `timestamp` is ISO-8601 UTC.
/// The `webhook-id` header carries the same `eventId`.
pub fn delivery_body(envelope: &Envelope, timestamp: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "eventId": envelope.event_id(),
        "name": EVENT_KNOCK_MESSAGE,
        "timestamp": timestamp,
        "data": envelope,
        "cursor": Value::Null,
    }))
    .unwrap_or_default()
}

/// The single-use callback challenge sent when a subscription is created; the
/// callback must answer 2xx with [`challenge_response`] for the same value.
pub fn challenge_body(challenge: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"type": "verification", "challenge": challenge})).unwrap_or_default()
}

/// What a callback answers to a verification challenge.
pub fn challenge_response(challenge: &Value) -> Value {
    json!({"challenge": challenge})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_header_and_tampering() {
        let secret = b"0123456789abcdef01234567";
        let s = sign(secret, "evt_1", 1700000000, b"{}");
        assert!(verify(secret, "evt_1", 1700000000, b"{}", &s));
        assert!(verify(
            secret,
            "evt_1",
            1700000000,
            b"{}",
            &format!("v1,bogus {s}")
        ));
        assert!(!verify(secret, "evt_1", 1700000001, b"{}", &s));
        assert!(!verify(secret, "evt_2", 1700000000, b"{}", &s));
        assert!(!verify(secret, "evt_1", 1700000000, b"{ }", &s));
        assert!(!verify(
            b"other-secret-other-secret",
            "evt_1",
            1700000000,
            b"{}",
            &s
        ));
        assert!(!verify(secret, "evt_1", 1700000000, b"{}", ""));
        assert!(!verify(secret, "evt_1", 1700000000, b"{}", "v2,AAAA"));
    }

    #[test]
    fn skew_window() {
        assert!(timestamp_fresh(1000, 1000 + MAX_SKEW_SECS));
        assert!(timestamp_fresh(1000, 1000 - MAX_SKEW_SECS));
        assert!(!timestamp_fresh(1000, 1000 + MAX_SKEW_SECS + 1));
        assert!(!timestamp_fresh(1000, 1000 - MAX_SKEW_SECS - 1));
    }

    #[test]
    fn whsec_is_strict() {
        let ok = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        assert_eq!(decode_whsec_secret(ok).unwrap().len(), 24);
        assert_eq!(encode_whsec_secret(&decode_whsec_secret(ok).unwrap()), ok);
        assert!(decode_whsec_secret("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").is_err());
        assert!(decode_whsec_secret("whsec_!!!not-base64!!!").is_err());
        assert!(decode_whsec_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS-").is_err());
        assert!(decode_whsec_secret("whsec_aGk=").is_err());
        assert!(decode_whsec_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw==").is_err());
        assert!(decode_whsec_secret(&encode_whsec_secret(&[7u8; 65])).is_err());
        assert!(decode_whsec_secret(&encode_whsec_secret(&[7u8; 64])).is_ok());
    }

    fn envelope() -> Envelope {
        Envelope {
            to: "alice".into(),
            from: json!({"kind": "opencode-session", "server": "srv1", "session_id": "ses_1"}),
            reply: Some(json!({"via": "knock", "label": "bob"})),
            correlation_id: "c1".into(),
            message: "hi".into(),
            hop_count: 0,
        }
    }

    #[test]
    fn envelope_validation() {
        let base = envelope();
        assert!(base.validate(8).is_ok());
        let mut hop = base.clone();
        hop.hop_count = 9;
        assert!(hop.validate(8).is_err());
        let mut no_kind = base.clone();
        no_kind.from = json!({"server": "x"});
        assert!(no_kind.validate(8).is_err());
        let mut bad_reply = base.clone();
        bad_reply.reply = Some(json!({"label": "x"}));
        assert!(bad_reply.validate(8).is_err());
        let mut empty = base.clone();
        empty.message.clear();
        assert!(empty.validate(8).is_err());
        let mut long = base.clone();
        long.message = "x".repeat(MAX_MESSAGE_BYTES + 1);
        assert!(long.validate(8).is_err());
        assert_eq!(base.event_id(), base.clone().event_id());
        let mut other = base.clone();
        other.correlation_id = "c2".into();
        assert_ne!(base.event_id(), other.event_id());
    }
}
