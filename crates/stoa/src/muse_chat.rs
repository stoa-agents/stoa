//! Muse wake / approval-answering module (feature `muse`): final tool and
//! scope surface, clearly-labelled stub backends.
//!
//! Why stubs, honestly:
//! - `muse.chat` / `muse.events`: the Gadget credential model is verified
//!   (SDK token `mgst_` from gadgets.muse.ai + BLE pairing in the Muse app
//!   yields a device refresh/access token pair; the credential is
//!   account-wide, with no per-chat grant). But speaking to Muse with it
//!   requires a Noise XX + Link protocol client in Rust. That is "fancy",
//!   not simple, and it is not built; pairing/custody is also the owner's
//!   decision. Until then these tools validate their inputs, audit-log
//!   the attempt, and fail loudly — no message is ever sent.
//! - `approvals.answer`: unverified, and the evidence points no. The
//!   official Gadget SDK only surfaces a `needs_approval` state; the
//!   decision itself lives in the Muse app, and no `allow_once`-style
//!   answering API was found in the SDK or in MuseKnock. The tool ships
//!   behind its final human-only scope so the scope split can be tested
//!   now, and fails loudly until a disposable pairing test proves an
//!   answering path exists.
//!
//! Every call that reaches this module — valid, invalid, rejected
//! `allow_always`, or stub failure — writes one audit row (who, when,
//! tool, outcome, session/approval id, decision, message hash+length).
//! Full message text and image bytes are never stored. Scope-denied
//! attempts are audit-logged by the `/mcp` middleware before it returns
//! 403 (see `audit_forbidden`). If the audit write fails, the call fails
//! with an internal error rather than proceeding unaudited.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rusqlite::params;
use serde::Serialize;
use serde_json::{Value, json};

use crate::db::Db;
use crate::util::{now_secs, sha256_hex};

/// Message cap for `muse.chat` (same order as the knock envelope cap).
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;
/// Verified Gadget image limit: images up to 2 MiB.
pub const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ID_CHARS: usize = 256;

pub const STUB_CHAT_BLOCKER: &str =
    "noise_link_client_not_built+pairing_and_custody_decision_pending";
pub const STUB_APPROVALS_BLOCKER: &str = "approval_answering_api_unverified_evidence_points_no";

#[derive(Debug)]
pub struct MuseError {
    kind: &'static str,
    message: String,
    stub: bool,
    blocker: Option<&'static str>,
}

impl std::fmt::Display for MuseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for MuseError {}

impl MuseError {
    pub fn kind(&self) -> &'static str {
        self.kind
    }
    pub fn is_stub(&self) -> bool {
        self.stub
    }
    pub fn blocker(&self) -> Option<&'static str> {
        self.blocker
    }
    fn invalid(message: String) -> Self {
        MuseError {
            kind: "invalid_params",
            message,
            stub: false,
            blocker: None,
        }
    }
    fn internal(message: String) -> Self {
        MuseError {
            kind: "internal_error",
            message,
            stub: false,
            blocker: None,
        }
    }
}

type MResult<T> = Result<T, MuseError>;

/// Validated-at-the-module-boundary inputs. The tool layer passes raw
/// shapes through so validation failures are audit-logged here, not lost
/// in parameter deserialization.
#[derive(Debug, Clone)]
pub struct ChatParams {
    pub message: String,
    pub session_id: Option<String>,
    pub image: Option<ImageParams>,
}

#[derive(Debug, Clone)]
pub struct ImageParams {
    pub media_type: String,
    pub data_base64: String,
}

#[derive(Debug, Clone)]
pub struct EventsParams {
    pub session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalParams {
    pub approval_id: String,
    pub decision: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub id: i64,
    pub created_at: i64,
    pub principal: String,
    pub client_id: Option<String>,
    pub tool: String,
    pub outcome: String,
    pub session_id: Option<String>,
    pub approval_id: Option<String>,
    pub decision: Option<String>,
    pub message_len: Option<i64>,
    pub message_sha256: Option<String>,
    pub detail: Option<String>,
}

struct AuditEntry<'a> {
    principal: &'a str,
    client_id: Option<&'a str>,
    tool: &'a str,
    outcome: &'a str,
    session_id: Option<&'a str>,
    approval_id: Option<&'a str>,
    decision: Option<&'a str>,
    message: Option<&'a str>,
    detail: Option<String>,
}

pub struct MuseService {
    db: Arc<Db>,
}

impl MuseService {
    pub fn new(db: Arc<Db>) -> anyhow::Result<Arc<Self>> {
        db.conn().execute_batch(
            "CREATE TABLE IF NOT EXISTS muse_audit_log(
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               created_at INTEGER NOT NULL,
               principal TEXT NOT NULL,
               client_id TEXT,
               tool TEXT NOT NULL,
               outcome TEXT NOT NULL,
               session_id TEXT,
               approval_id TEXT,
               decision TEXT,
               message_len INTEGER,
               message_sha256 TEXT,
               detail TEXT);
             CREATE INDEX IF NOT EXISTS muse_audit_log_created
               ON muse_audit_log(created_at);",
        )?;
        Ok(Arc::new(MuseService { db }))
    }

    fn audit(&self, entry: AuditEntry<'_>) -> MResult<()> {
        let (message_len, message_sha256) = match entry.message {
            Some(m) => (Some(m.len() as i64), Some(sha256_hex(m))),
            None => (None, None),
        };
        self.db
            .conn()
            .execute(
                "INSERT INTO muse_audit_log
                   (created_at, principal, client_id, tool, outcome,
                    session_id, approval_id, decision, message_len,
                    message_sha256, detail)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    now_secs(),
                    entry.principal,
                    entry.client_id,
                    entry.tool,
                    entry.outcome,
                    entry.session_id,
                    entry.approval_id,
                    entry.decision,
                    message_len,
                    message_sha256,
                    entry.detail,
                ],
            )
            .map_err(|e| {
                MuseError::internal(format!(
                    "audit log write failed; refusing to proceed unaudited: {e}"
                ))
            })?;
        Ok(())
    }

    /// Audit a scope-denied attempt (called by the `/mcp` middleware,
    /// which blocks the call before the tool handler runs). Best-effort
    /// fields are extracted from the raw arguments by the caller; message
    /// text, if present, is hashed, never stored. A failed audit write
    /// here must not turn the 403 into a 500, so it is logged instead.
    pub fn audit_forbidden(
        &self,
        principal: &str,
        client_id: Option<&str>,
        tool: &str,
        arguments: &Value,
    ) {
        let session_id = arguments.get("session_id").and_then(|v| v.as_str());
        let approval_id = arguments.get("approval_id").and_then(|v| v.as_str());
        let decision = arguments.get("decision").and_then(|v| v.as_str());
        let message = arguments.get("message").and_then(|v| v.as_str());
        if let Err(e) = self.audit(AuditEntry {
            principal,
            client_id,
            tool,
            outcome: "forbidden",
            session_id,
            approval_id,
            decision,
            message,
            detail: Some("insufficient_scope".into()),
        }) {
            tracing::error!("muse audit (forbidden {tool} by {principal}) failed: {e}");
        }
    }

    /// Recent audit rows, newest first. Operator/test surface only — this
    /// is deliberately not exposed as an MCP tool (rows name principals
    /// and session/approval ids).
    pub fn list_audit(&self, limit: i64) -> anyhow::Result<Vec<AuditRecord>> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT id,created_at,principal,client_id,tool,outcome,session_id,
                    approval_id,decision,message_len,message_sha256,detail
             FROM muse_audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 10_000)], |r| {
            Ok(AuditRecord {
                id: r.get(0)?,
                created_at: r.get(1)?,
                principal: r.get(2)?,
                client_id: r.get(3)?,
                tool: r.get(4)?,
                outcome: r.get(5)?,
                session_id: r.get(6)?,
                approval_id: r.get(7)?,
                decision: r.get(8)?,
                message_len: r.get(9)?,
                message_sha256: r.get(10)?,
                detail: r.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// `muse.chat` stub: validate, audit, fail loudly. Never sends.
    pub fn chat(
        &self,
        principal: &str,
        client_id: Option<&str>,
        params: &ChatParams,
    ) -> MResult<Value> {
        let validation = validate_chat(params);
        let (outcome, detail) = match &validation {
            Ok(image_bytes) => (
                "stub_not_implemented",
                Some(match image_bytes {
                    Some(n) => format!("image_bytes={n}"),
                    None => "image=none".to_string(),
                }),
            ),
            Err(e) => ("invalid_params", Some(e.message.clone())),
        };
        self.audit(AuditEntry {
            principal,
            client_id,
            tool: "muse.chat",
            outcome,
            session_id: params.session_id.as_deref(),
            approval_id: None,
            decision: None,
            message: Some(&params.message),
            detail,
        })?;
        validation?;
        Err(MuseError {
            kind: "stub_not_implemented",
            message: "muse.chat stub: backend not implemented — a real \
                      implementation requires a Noise XX + Link protocol \
                      client in Rust (fancy, not built) plus the owner's \
                      pairing/credential-custody decision; no message was sent"
                .into(),
            stub: true,
            blocker: Some(STUB_CHAT_BLOCKER),
        })
    }

    /// `muse.events` stub: validate, audit, fail loudly. Never subscribes.
    pub fn events(
        &self,
        principal: &str,
        client_id: Option<&str>,
        params: &EventsParams,
    ) -> MResult<Value> {
        let validation = validate_optional_id("session_id", params.session_id.as_deref());
        let (outcome, detail) = match &validation {
            Ok(()) => ("stub_not_implemented", None),
            Err(e) => ("invalid_params", Some(e.message.clone())),
        };
        self.audit(AuditEntry {
            principal,
            client_id,
            tool: "muse.events",
            outcome,
            session_id: params.session_id.as_deref(),
            approval_id: None,
            decision: None,
            message: None,
            detail,
        })?;
        validation?;
        Err(MuseError {
            kind: "stub_not_implemented",
            message: "muse.events stub: backend not implemented — reply \
                      subscription needs the same unbuilt Noise XX + Link \
                      protocol client as muse.chat; nothing was subscribed"
                .into(),
            stub: true,
            blocker: Some(STUB_CHAT_BLOCKER),
        })
    }

    /// `approvals.answer` stub: validate (allow_once|deny only;
    /// `allow_always` is rejected explicitly and permanently), audit,
    /// fail loudly. Never applies a decision.
    pub fn answer_approval(
        &self,
        principal: &str,
        client_id: Option<&str>,
        params: &ApprovalParams,
    ) -> MResult<Value> {
        let (outcome, error) = match validate_approval(params) {
            Ok(()) => (
                "stub_unverified",
                MuseError {
                    kind: "stub_unverified",
                    message: "approvals.answer stub: backend unverified — no \
                              verified API exists to answer Muse approval \
                              cards (the Gadget SDK surfaces needs_approval \
                              state only; the decision lives in the Muse \
                              app); no decision was applied"
                        .into(),
                    stub: true,
                    blocker: Some(STUB_APPROVALS_BLOCKER),
                },
            ),
            Err(e) => (
                if params.decision == "allow_always" {
                    "rejected_allow_always"
                } else {
                    "invalid_params"
                },
                e,
            ),
        };
        self.audit(AuditEntry {
            principal,
            client_id,
            tool: "approvals.answer",
            outcome,
            session_id: None,
            approval_id: Some(&params.approval_id),
            decision: Some(&params.decision),
            message: None,
            detail: Some(error.message.clone()),
        })?;
        Err(error)
    }
}

fn validate_optional_id(field: &str, value: Option<&str>) -> MResult<()> {
    match value {
        None => Ok(()),
        Some(v) => validate_id(field, v),
    }
}

fn validate_id(field: &str, value: &str) -> MResult<()> {
    if value.is_empty()
        || value.chars().count() > MAX_ID_CHARS
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MuseError::invalid(format!(
            "{field} must be 1-{MAX_ID_CHARS} chars with no whitespace or control characters"
        )));
    }
    Ok(())
}

/// Returns the decoded image size when an image is present.
fn validate_chat(params: &ChatParams) -> MResult<Option<usize>> {
    if params.message.trim().is_empty() {
        return Err(MuseError::invalid("message must not be empty".into()));
    }
    if params.message.len() > MAX_MESSAGE_BYTES {
        return Err(MuseError::invalid(format!(
            "message is {} bytes, over the {MAX_MESSAGE_BYTES}-byte cap",
            params.message.len()
        )));
    }
    validate_optional_id("session_id", params.session_id.as_deref())?;
    match &params.image {
        None => Ok(None),
        Some(image) => {
            if !matches!(
                image.media_type.as_str(),
                "image/png" | "image/jpeg" | "image/gif" | "image/webp"
            ) {
                return Err(MuseError::invalid(format!(
                    "image.media_type must be image/png, image/jpeg, image/gif \
                     or image/webp, got {:?}",
                    image.media_type
                )));
            }
            let decoded = B64.decode(image.data_base64.trim()).map_err(|_| {
                MuseError::invalid("image.data_base64 is not valid standard base64".into())
            })?;
            if decoded.is_empty() {
                return Err(MuseError::invalid("image must not be empty".into()));
            }
            if decoded.len() > MAX_IMAGE_BYTES {
                return Err(MuseError::invalid(format!(
                    "image is {} bytes, over the verified 2 MiB Gadget limit",
                    decoded.len()
                )));
            }
            Ok(Some(decoded.len()))
        }
    }
}

fn validate_approval(params: &ApprovalParams) -> MResult<()> {
    validate_id("approval_id", &params.approval_id)?;
    match params.decision.as_str() {
        "allow_once" | "deny" => Ok(()),
        "allow_always" => Err(MuseError {
            kind: "decision_not_allowed",
            message: "allow_always is never accepted: approvals.answer only \
                      takes allow_once or deny, so no caller can grant \
                      standing permission through this surface"
                .into(),
            stub: false,
            blocker: None,
        }),
        other => Err(MuseError::invalid(format!(
            "decision must be allow_once or deny, got {other:?}"
        ))),
    }
}

/// Structured error data for the MCP tool layer.
pub fn error_data(e: &MuseError) -> Value {
    json!({
        "kind": e.kind(),
        "stub": e.is_stub(),
        "blocker": e.blocker(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Arc<MuseService> {
        MuseService::new(Arc::new(Db::open_memory().unwrap())).unwrap()
    }

    fn chat_params() -> ChatParams {
        ChatParams {
            message: "hello alice".into(),
            session_id: Some("ses_123".into()),
            image: None,
        }
    }

    #[test]
    fn chat_stub_is_labelled_and_audited_without_message_text() {
        let svc = service();
        let err = svc
            .chat("static:agent", Some("agent"), &chat_params())
            .unwrap_err();
        assert_eq!(err.kind(), "stub_not_implemented");
        assert!(err.is_stub());
        assert!(err.to_string().contains("stub"), "{err}");
        assert!(err.to_string().contains("Noise XX"), "{err}");
        assert!(err.to_string().contains("no message was sent"), "{err}");

        let rows = svc.list_audit(10).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.principal, "static:agent");
        assert_eq!(row.client_id.as_deref(), Some("agent"));
        assert_eq!(row.tool, "muse.chat");
        assert_eq!(row.outcome, "stub_not_implemented");
        assert_eq!(row.session_id.as_deref(), Some("ses_123"));
        assert_eq!(row.message_len, Some("hello alice".len() as i64));
        assert_eq!(
            row.message_sha256.as_deref(),
            Some(sha256_hex("hello alice").as_str())
        );
        assert!(row.created_at > 0);
        // Full text is nowhere in the row.
        assert!(!format!("{row:?}").contains("hello alice"));
    }

    #[test]
    fn chat_validation_shapes() {
        let svc = service();
        let mut p = chat_params();
        p.message = "  ".into();
        assert_eq!(
            svc.chat("a|b", None, &p).unwrap_err().kind(),
            "invalid_params"
        );
        let mut p = chat_params();
        p.session_id = Some("has space".into());
        assert_eq!(
            svc.chat("a|b", None, &p).unwrap_err().kind(),
            "invalid_params"
        );
        let mut p = chat_params();
        p.image = Some(ImageParams {
            media_type: "image/tiff".into(),
            data_base64: B64.encode(b"x"),
        });
        assert_eq!(
            svc.chat("a|b", None, &p).unwrap_err().kind(),
            "invalid_params"
        );
        let mut p = chat_params();
        p.image = Some(ImageParams {
            media_type: "image/png".into(),
            data_base64: "!!!not-base64!!!".into(),
        });
        assert_eq!(
            svc.chat("a|b", None, &p).unwrap_err().kind(),
            "invalid_params"
        );
        let mut p = chat_params();
        p.image = Some(ImageParams {
            media_type: "image/png".into(),
            data_base64: B64.encode(vec![0u8; MAX_IMAGE_BYTES + 1]),
        });
        let err = svc.chat("a|b", None, &p).unwrap_err();
        assert_eq!(err.kind(), "invalid_params");
        assert!(err.to_string().contains("2 MiB"), "{err}");
        // A valid small image reaches the labelled stub, audited by size.
        let mut p = chat_params();
        p.image = Some(ImageParams {
            media_type: "image/png".into(),
            data_base64: B64.encode(b"\x89PNG"),
        });
        assert_eq!(
            svc.chat("a|b", None, &p).unwrap_err().kind(),
            "stub_not_implemented"
        );
        let rows = svc.list_audit(10).unwrap();
        assert_eq!(rows.len(), 6, "every attempt audited: {rows:?}");
        assert_eq!(rows[0].detail.as_deref(), Some("image_bytes=4"));
    }

    #[test]
    fn approvals_stub_allow_always_rejected_and_audited() {
        let svc = service();
        for decision in ["allow_once", "deny"] {
            let err = svc
                .answer_approval(
                    "iss|owner",
                    Some("owner-client"),
                    &ApprovalParams {
                        approval_id: "appr_1".into(),
                        decision: decision.into(),
                    },
                )
                .unwrap_err();
            assert_eq!(err.kind(), "stub_unverified", "{decision}");
            assert!(err.is_stub());
            assert!(err.to_string().contains("unverified"), "{err}");
            assert!(err.to_string().contains("no decision was applied"), "{err}");
        }
        let err = svc
            .answer_approval(
                "iss|owner",
                Some("owner-client"),
                &ApprovalParams {
                    approval_id: "appr_1".into(),
                    decision: "allow_always".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), "decision_not_allowed");
        assert!(
            err.to_string().contains("allow_always is never accepted"),
            "{err}"
        );
        let err = svc
            .answer_approval(
                "iss|owner",
                None,
                &ApprovalParams {
                    approval_id: "appr_1".into(),
                    decision: "maybe".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), "invalid_params");

        let rows = svc.list_audit(10).unwrap();
        assert_eq!(rows.len(), 4);
        let outcomes: Vec<&str> = rows.iter().map(|r| r.outcome.as_str()).collect();
        assert_eq!(
            outcomes,
            vec![
                "invalid_params",
                "rejected_allow_always",
                "stub_unverified",
                "stub_unverified"
            ]
        );
        assert!(rows.iter().all(|r| r.tool == "approvals.answer"));
        assert!(
            rows.iter()
                .all(|r| r.approval_id.as_deref() == Some("appr_1"))
        );
        assert_eq!(rows[1].decision.as_deref(), Some("allow_always"));
    }

    #[test]
    fn events_stub_and_forbidden_audit() {
        let svc = service();
        let err = svc
            .events(
                "static:agent",
                Some("agent"),
                &EventsParams { session_id: None },
            )
            .unwrap_err();
        assert_eq!(err.kind(), "stub_not_implemented");
        svc.audit_forbidden(
            "static:agent",
            Some("agent"),
            "approvals.answer",
            &json!({"approval_id": "appr_9", "decision": "allow_once"}),
        );
        let rows = svc.list_audit(10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].outcome, "forbidden");
        assert_eq!(rows[0].approval_id.as_deref(), Some("appr_9"));
        assert_eq!(rows[1].tool, "muse.events");
    }
}
