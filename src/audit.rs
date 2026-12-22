use serde::{Deserialize, Serialize};

use crate::detector::RuleKind;

/// Traffic direction relative to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditDirection {
    In,
    Out,
}

impl AuditDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

/// Action taken on a detected span or placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditAction {
    Redacted,
    Restored,
}

impl AuditAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Redacted => "redacted",
            Self::Restored => "restored",
        }
    }
}

/// Metadata-only audit event.
///
/// Structurally excludes raw secret text, raw tokens, and prompt/response bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub request_id: String,
    pub direction: AuditDirection,
    pub rule_type: String,
    pub action: AuditAction,
    pub byte_offset: usize,
    pub match_len: usize,
    pub latency_us: u64,
}

impl AuditEvent {
    pub fn new(
        request_id: impl Into<String>,
        direction: AuditDirection,
        rule_type: RuleKind,
        action: AuditAction,
        byte_offset: usize,
        match_len: usize,
        latency_us: u64,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            direction,
            rule_type: rule_type.as_str().to_string(),
            action,
            byte_offset,
            match_len,
            latency_us,
        }
    }

    pub fn truncated(
        request_id: impl Into<String>,
        direction: AuditDirection,
        rule_type: impl Into<String>,
        byte_offset: usize,
        match_len: usize,
        latency_us: u64,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            direction,
            rule_type: rule_type.into(),
            action: AuditAction::Redacted,
            byte_offset,
            match_len,
            latency_us,
        }
    }
}

/// Emits a structured metadata-only audit log line under `target: "audit"`.
pub fn emit_audit_event(event: &AuditEvent) {
    tracing::info!(
        target: "audit",
        request_id = %event.request_id,
        direction = event.direction.as_str(),
        rule_type = %event.rule_type,
        action = event.action.as_str(),
        byte_offset = event.byte_offset,
        match_len = event.match_len,
        latency_us = event.latency_us,
        "redaction_event"
    );
}
