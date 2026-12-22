use std::sync::Arc;
use std::time::Instant;

use regex_automata::meta::Regex;

use crate::audit::{AuditAction, AuditDirection, AuditEvent, emit_audit_event};
use crate::config::{HoldbackConfig, RedactMode};
use crate::detector::{DetectionPipeline, RuleKind};
use crate::vault::Vault;

const PLACEHOLDER_PREFIXES: &[&str] = &[
    "PEM_KEY_", "JWT_", "API_KEY_", "EMAIL_", "CARD_", "PHONE_", "IPV4_",
];
const TRUNCATED_PEM_PLACEHOLDER: &str = "<PEM_KEY_TRUNCATED>";
const TRUNCATED_PEM_TAIL_BYTES: usize = 64;

/// Summary counters collected by a `StreamRedactor` instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedactionStats {
    pub redacted_count: u64,
    pub restored_count: u64,
    pub truncated_count: u64,
    pub peak_buffer_bytes: usize,
    pub total_scan_us: u64,
    pub by_rule: [u64; 7],
}

pub fn rule_kind_index(kind: RuleKind) -> usize {
    match kind {
        RuleKind::PemKey => 0,
        RuleKind::Jwt => 1,
        RuleKind::ApiKey => 2,
        RuleKind::Email => 3,
        RuleKind::Card => 4,
        RuleKind::Phone => 5,
        RuleKind::Ipv4 => 6,
    }
}

#[derive(Debug, Clone, Copy)]
enum Replacement {
    Redact {
        kind: RuleKind,
        start: usize,
        end: usize,
    },
    Restore {
        start: usize,
        end: usize,
    },
}

impl Replacement {
    fn start(self) -> usize {
        match self {
            Self::Redact { start, .. } | Self::Restore { start, .. } => start,
        }
    }

    fn end(self) -> usize {
        match self {
            Self::Redact { end, .. } | Self::Restore { end, .. } => end,
        }
    }
}

/// Stateful two-tier holdback redactor for streaming UTF-8 text.
///
/// Owns its per-request `Vault` so the redactor can live cleanly inside `'static + Send`
/// async SSE streams without extra locking. Call [`Self::into_vault`] to pass the
/// populated vault from inbound request redaction to outbound stream redaction.
pub struct StreamRedactor {
    buffer: String,
    tail_bytes: usize,
    max_hold_bytes: usize,
    mode: RedactMode,
    direction: AuditDirection,
    request_id: String,
    audit_enabled: bool,
    processed_offset: usize,
    in_truncated_pem: bool,
    pem_end_regex: Option<Regex>,
    pipeline: Arc<DetectionPipeline>,
    vault: Vault,
    stats: RedactionStats,
}

impl StreamRedactor {
    pub fn new(
        pipeline: Arc<DetectionPipeline>,
        vault: Vault,
        holdback: HoldbackConfig,
        mode: RedactMode,
        direction: AuditDirection,
        request_id: impl Into<String>,
        audit_enabled: bool,
    ) -> Self {
        let pem_end_regex = Regex::new(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----").ok();
        Self {
            buffer: String::new(),
            tail_bytes: holdback.tail_bytes,
            max_hold_bytes: holdback.max_hold_bytes.max(holdback.tail_bytes.max(1)),
            mode,
            direction,
            request_id: request_id.into(),
            audit_enabled,
            processed_offset: 0,
            in_truncated_pem: false,
            pem_end_regex,
            pipeline,
            vault,
            stats: RedactionStats::default(),
        }
    }

    /// Push a streaming text chunk and return the safely scrubbed/restored prefix.
    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.buffer.push_str(chunk);
        if self.buffer.len() > self.stats.peak_buffer_bytes {
            self.stats.peak_buffer_bytes = self.buffer.len();
        }
        self.process(false)
    }

    /// Flush all buffered trailing bytes at end-of-stream.
    pub fn flush(&mut self) -> String {
        self.process(true)
    }

    /// Convenience helper for non-streaming text (`push` + `flush`).
    pub fn redact_full(&mut self, input: &str) -> String {
        let mut out = self.push(input);
        out.push_str(&self.flush());
        out
    }

    pub fn stats(&self) -> RedactionStats {
        self.stats
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    pub fn into_vault(self) -> Vault {
        self.vault
    }

    fn process(&mut self, is_flush: bool) -> String {
        let mut out = String::new();

        // Loop so exiting `in_truncated_pem` immediately processes any trailing prose.
        loop {
            if self.buffer.is_empty() {
                break;
            }

            if self.in_truncated_pem {
                if let Some(end_pos) = self.find_pem_end(&self.buffer) {
                    self.buffer.drain(..end_pos);
                    self.processed_offset += end_pos;
                    self.in_truncated_pem = false;
                    continue;
                }
                if is_flush {
                    self.processed_offset += self.buffer.len();
                    self.buffer.clear();
                    self.in_truncated_pem = false;
                } else if self.buffer.len() > TRUNCATED_PEM_TAIL_BYTES {
                    let drop_len =
                        floor_char_boundary(&self.buffer, self.buffer.len() - TRUNCATED_PEM_TAIL_BYTES);
                    self.buffer.drain(..drop_len);
                    self.processed_offset += drop_len;
                }
                break;
            }

            let scan_start = Instant::now();
            let over_cap = self.buffer.len() > self.max_hold_bytes;

            // Fail closed on oversized unclosed PEM blocks before running normal emission.
            if over_cap
                && !is_flush
                && let Some(pem_start) = self.find_unclosed_pem_start(&self.buffer)
            {
                let prefix_out = self.emit_range(pem_start, scan_start);
                out.push_str(&prefix_out);
                out.push_str(TRUNCATED_PEM_PLACEHOLDER);

                let dropped = self.buffer.len();
                let latency_us = scan_start.elapsed().as_micros() as u64;
                self.stats.redacted_count += 1;
                self.stats.truncated_count += 1;
                self.stats.by_rule[rule_kind_index(RuleKind::PemKey)] += 1;
                self.stats.total_scan_us += latency_us;
                if self.audit_enabled {
                    let event = AuditEvent::truncated(
                        &self.request_id,
                        self.direction,
                        "pem_key_truncated",
                        self.processed_offset,
                        dropped,
                        latency_us,
                    );
                    emit_audit_event(&event);
                }

                // Keep a tiny tail only to detect the closing END fence if it arrives later.
                let keep_from =
                    floor_char_boundary(&self.buffer, self.buffer.len().saturating_sub(TRUNCATED_PEM_TAIL_BYTES));
                self.buffer.drain(..keep_from);
                self.processed_offset += keep_from;
                self.in_truncated_pem = true;
                break;
            }

            let safe_end = if is_flush {
                self.buffer.len()
            } else {
                // Tier 1: Bounded UTF-8-safe trailing window.
                let mut idx =
                    floor_char_boundary(&self.buffer, self.buffer.len().saturating_sub(self.tail_bytes));

                // Tier 2: Pull back to earliest open-prefix candidate, unless over hard cap.
                if !over_cap {
                    if let Some(open_pos) = self.pipeline.has_open_prefix(&self.buffer)
                        && open_pos < idx
                    {
                        idx = open_pos;
                    }
                    if self.mode == RedactMode::Restore
                        && let Some(ph_pos) = find_open_placeholder(&self.buffer)
                        && ph_pos < idx
                    {
                        idx = ph_pos;
                    }
                }
                floor_char_boundary(&self.buffer, idx)
            };

            if safe_end == 0 && !is_flush {
                self.stats.total_scan_us += scan_start.elapsed().as_micros() as u64;
                break;
            }

            let chunk_out = self.emit_range(safe_end, scan_start);
            out.push_str(&chunk_out);
            self.stats.total_scan_us += scan_start.elapsed().as_micros() as u64;
            break;
        }

        out
    }

