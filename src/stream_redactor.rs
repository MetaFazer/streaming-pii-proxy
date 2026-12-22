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

    fn emit_range(&mut self, mut safe_end: usize, scan_start: Instant) -> String {
        if safe_end == 0 {
            return String::new();
        }

        let matches = self.pipeline.scan(&self.buffer);
        let mut ops: Vec<Replacement> = matches
            .into_iter()
            .map(|m| Replacement::Redact {
                kind: m.kind,
                start: m.start,
                end: m.end,
            })
            .collect();

        if self.mode == RedactMode::Restore {
            for (s, e) in find_restorable_placeholders(&self.buffer, &self.vault) {
                let overlaps_redaction = ops.iter().any(|r| s < r.end() && r.start() < e);
                if !overlaps_redaction {
                    ops.push(Replacement::Restore { start: s, end: e });
                }
            }
            ops.sort_by_key(|r| r.start());
        }

        // Overlap-safe emission: never slice inside a match or placeholder crossing `safe_end`.
        for op in &ops {
            if op.start() < safe_end && op.end() > safe_end {
                safe_end = floor_char_boundary(&self.buffer, op.start());
                break;
            }
        }

        if safe_end == 0 {
            return String::new();
        }

        let latency_us = scan_start.elapsed().as_micros() as u64;
        let mut out = String::with_capacity(safe_end);
        let mut cursor = 0usize;

        for op in ops {
            if op.end() > safe_end {
                break;
            }
            if op.start() < cursor {
                continue;
            }
            out.push_str(&self.buffer[cursor..op.start()]);

            match op {
                Replacement::Redact { kind, start, end } => {
                    let secret = &self.buffer[start..end];
                    let placeholder = self.vault.get_or_insert(kind, secret);
                    out.push_str(&placeholder);
                    self.stats.redacted_count += 1;
                    self.stats.by_rule[rule_kind_index(kind)] += 1;
                    if self.audit_enabled {
                        let event = AuditEvent::new(
                            &self.request_id,
                            self.direction,
                            kind,
                            AuditAction::Redacted,
                            self.processed_offset + start,
                            end - start,
                            latency_us,
                        );
                        emit_audit_event(&event);
                    }
                }
                Replacement::Restore { start, end } => {
                    let ph = &self.buffer[start..end];
                    if let Some(secret) = self.vault.restore(ph) {
                        // Emit restored secret directly without re-scanning it.
                        out.push_str(secret);
                        self.stats.restored_count += 1;
                        if self.audit_enabled {
                            let event = AuditEvent::new(
                                &self.request_id,
                                self.direction,
                                placeholder_rule_kind(ph).unwrap_or(RuleKind::ApiKey),
                                AuditAction::Restored,
                                self.processed_offset + start,
                                end - start,
                                latency_us,
                            );
                            emit_audit_event(&event);
                        }
                    } else {
                        out.push_str(ph);
                    }
                }
            }

            cursor = op.end();
        }

        out.push_str(&self.buffer[cursor..safe_end]);
        self.buffer.drain(..safe_end);
        self.processed_offset += safe_end;
        out
    }

    fn find_unclosed_pem_start(&self, text: &str) -> Option<usize> {
        let start = text.find("-----BEGIN")?;
        if self.find_pem_end(&text[start..]).is_some() {
            return None;
        }
        Some(floor_char_boundary(text, start))
    }

    fn find_pem_end(&self, text: &str) -> Option<usize> {
        let re = self.pem_end_regex.as_ref()?;
        re.find(text).map(|m| m.end())
    }
}

/// Steps backward to the nearest valid UTF-8 char boundary at or before `idx`.
pub fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Finds complete placeholders present in `vault` (`<API_KEY_1>`, `<EMAIL_2>`, etc.).
fn find_restorable_placeholders(text: &str, vault: &Vault) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(rel_close) = text[i + 1..].find('>')
        {
            let end = i + 1 + rel_close + 1;
            let candidate = &text[i..end];
            if is_well_formed_placeholder(candidate) && vault.restore(candidate).is_some() {
                out.push((i, end));
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Returns the earliest byte offset of an unclosed `<...` placeholder prefix.
fn find_open_placeholder(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'<' {
            continue;
        }
        let rest = &text[i + 1..];
        if rest.contains('>') {
            continue;
        }
        if rest.is_empty() {
            return Some(i);
        }
        // Check if `rest` is either a prefix of a known placeholder label
        // or a known label followed by one or more digits.
        for prefix in PLACEHOLDER_PREFIXES {
            if prefix.starts_with(rest) {
                return Some(i);
            }
            if let Some(digits) = rest.strip_prefix(prefix)
                && (digits.is_empty() || digits.bytes().all(|d| d.is_ascii_digit()))
            {
                return Some(i);
            }
        }
    }
    None
}

fn is_well_formed_placeholder(candidate: &str) -> bool {
    let Some(inner) = candidate
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
    else {
        return false;
    };
    for prefix in PLACEHOLDER_PREFIXES {
        if let Some(digits) = inner.strip_prefix(prefix) {
            return !digits.is_empty() && digits.bytes().all(|d| d.is_ascii_digit());
        }
    }
    false
}

fn placeholder_rule_kind(candidate: &str) -> Option<RuleKind> {
    let inner = candidate.strip_prefix('<')?.strip_suffix('>')?;
    if inner.starts_with("PEM_KEY_") {
        Some(RuleKind::PemKey)
    } else if inner.starts_with("JWT_") {
        Some(RuleKind::Jwt)
    } else if inner.starts_with("API_KEY_") {
        Some(RuleKind::ApiKey)
    } else if inner.starts_with("EMAIL_") {
        Some(RuleKind::Email)
    } else if inner.starts_with("CARD_") {
        Some(RuleKind::Card)
    } else if inner.starts_with("PHONE_") {
        Some(RuleKind::Phone)
    } else if inner.starts_with("IPV4_") {
        Some(RuleKind::Ipv4)
    } else {
        None
    }
}
