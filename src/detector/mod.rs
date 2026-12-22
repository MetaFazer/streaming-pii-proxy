pub mod rules;
pub mod validators;

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::config::RuleConfig;
use crate::error::ProxyError;
use rules::{
    CompiledRules, SECRET_PREFIXES, has_email_boundary, has_left_token_boundary,
    has_numeric_boundary, has_right_token_boundary,
};
use validators::{is_high_entropy_key, is_valid_ipv4, luhn_check};

/// Category of sensitive entity detected deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    PemKey,
    Jwt,
    ApiKey,
    Email,
    Card,
    Phone,
    Ipv4,
}

impl RuleKind {
    pub const ALL: [RuleKind; 7] = [
        Self::PemKey,
        Self::Jwt,
        Self::ApiKey,
        Self::Email,
        Self::Card,
        Self::Phone,
        Self::Ipv4,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PemKey => "pem_key",
            Self::Jwt => "jwt",
            Self::ApiKey => "api_key",
            Self::Email => "email",
            Self::Card => "card",
            Self::Phone => "phone",
            Self::Ipv4 => "ipv4",
        }
    }

    pub fn placeholder_prefix(self) -> &'static str {
        match self {
            Self::PemKey => "PEM_KEY",
            Self::Jwt => "JWT",
            Self::ApiKey => "API_KEY",
            Self::Email => "EMAIL",
            Self::Card => "CARD",
            Self::Phone => "PHONE",
            Self::Ipv4 => "IPV4",
        }
    }

    /// Higher number wins during deterministic overlap resolution.
    pub fn priority(self) -> u8 {
        match self {
            Self::PemKey => 70,
            Self::Jwt => 60,
            Self::ApiKey => 50,
            Self::Email => 40,
            Self::Card => 30,
            Self::Phone => 20,
            Self::Ipv4 => 10,
        }
    }
}

/// Non-overlapping match span (UTF-8 byte offsets into the scanned `&str`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectionMatch {
    pub kind: RuleKind,
    pub start: usize,
    pub end: usize,
}

impl DetectionMatch {
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.start >= self.end
    }
}

/// Read-only, `Send + Sync` detection pipeline shared lock-free behind `Arc`.
#[derive(Debug)]
pub struct DetectionPipeline {
    rules: CompiledRules,
    config: RuleConfig,
}

impl DetectionPipeline {
    pub fn new(config: RuleConfig) -> Result<Self, ProxyError> {
        let rules = CompiledRules::build()?;
        Ok(Self { rules, config })
    }

    pub fn config(&self) -> RuleConfig {
        self.config
    }

    /// Approximate maximum byte length of bounded rules (cards, emails, phones, IPv4).
    /// Used as guidance for Tier-1 holdback sizing.
    pub fn max_bounded_rule_len(&self) -> usize {
        128
    }

    /// Scan `text` and return sorted, strictly non-overlapping detections.
    pub fn scan(&self, text: &str) -> Vec<DetectionMatch> {
        if text.is_empty() {
            return Vec::new();
        }

        let mut raw = Vec::new();

        // Fast Aho-Corasick pre-filter check for prefix-based secret rules.
        let has_secret_prefix = self.rules.prefix_automaton.find(text).is_some();

        if has_secret_prefix && self.config.pem_key {
            for m in self.rules.pem_key.find_iter(text) {
                raw.push(DetectionMatch {
                    kind: RuleKind::PemKey,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }

        if has_secret_prefix && self.config.jwt {
            for m in self.rules.jwt.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if has_left_token_boundary(text, s) && has_right_token_boundary(text, e) {
                    raw.push(DetectionMatch {
                        kind: RuleKind::Jwt,
                        start: s,
                        end: e,
                    });
                }
            }
        }

        if has_secret_prefix && self.config.api_key {
            for m in self.rules.api_key.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if !has_left_token_boundary(text, s) || !has_right_token_boundary(text, e) {
                    continue;
                }
                let candidate = &text[s..e];
                if self.config.use_validators
                    && !is_high_entropy_key(candidate, self.config.min_entropy)
                {
                    continue;
                }
                raw.push(DetectionMatch {
                    kind: RuleKind::ApiKey,
                    start: s,
                    end: e,
                });
            }
        }

        if self.config.email {
            for m in self.rules.email.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if has_email_boundary(text, s, e) {
                    raw.push(DetectionMatch {
                        kind: RuleKind::Email,
                        start: s,
                        end: e,
                    });
                }
            }
        }

        if self.config.card {
            for m in self.rules.card.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if !has_numeric_boundary(text, s, e, true) {
                    continue;
                }
                let candidate = &text[s..e];
                let digit_count = candidate.bytes().filter(|b| b.is_ascii_digit()).count();
                if !(13..=19).contains(&digit_count) {
                    continue;
                }
                if self.config.use_validators && !luhn_check(candidate) {
                    continue;
                }
                raw.push(DetectionMatch {
                    kind: RuleKind::Card,
                    start: s,
                    end: e,
                });
            }
        }

        if self.config.phone {
            for m in self.rules.phone.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if !has_numeric_boundary(text, s, e, true) {
                    continue;
                }
                let candidate = &text[s..e];
                let digit_count = candidate.bytes().filter(|b| b.is_ascii_digit()).count();
                if !(10..=15).contains(&digit_count) {
                    continue;
                }
                // Avoid flagging pure YYYY-MM-DD style or very low-structure numeric IDs
                // when validated mode is on; formatted 10-15 digit phone patterns pass.
                if self.config.use_validators
                    && candidate.bytes().filter(|&b| b == b'-').count() == 2
                    && candidate.len() == 10
                {
                    continue;
                }
                raw.push(DetectionMatch {
                    kind: RuleKind::Phone,
                    start: s,
                    end: e,
                });
            }
        }

        if self.config.ipv4 {
            for m in self.rules.ipv4.find_iter(text) {
                let s = m.start();
                let e = m.end();
                if !has_numeric_boundary(text, s, e, true) {
                    continue;
                }
                let candidate = &text[s..e];
                if self.config.use_validators && !is_valid_ipv4(candidate) {
                    continue;
                }
                raw.push(DetectionMatch {
                    kind: RuleKind::Ipv4,
                    start: s,
                    end: e,
                });
            }
        }

        resolve_overlaps(raw)
    }

    /// Returns the earliest byte offset in `text` of a potentially unclosed
    /// multi-chunk secret prefix (`-----BEGIN`, `eyJ`, `sk-`, `AKIA`, `ghp_`,
    /// `github_pat_`, `AIza`) so `StreamRedactor` can extend Tier-2 holdback.
    pub fn has_open_prefix(&self, text: &str) -> Option<usize> {
        let mut earliest: Option<usize> = None;

        for m in self.rules.prefix_automaton.find_overlapping_iter(text) {
            let start = m.start();
            let prefix = SECRET_PREFIXES[m.pattern().as_usize()];

            if prefix == "-----BEGIN" {
                if !self.config.pem_key {
                    continue;
                }
                // Still open if no matching END marker exists after this BEGIN marker.
                let tail = &text[start..];
                if !self.rules.pem_key.is_match(tail) {
                    earliest = Some(earliest.map_or(start, |cur| cur.min(start)));
                }
                continue;
            }

            if !has_left_token_boundary(text, start) {
                continue;
            }

            let tail = &text[start..];
            let open = match prefix {
                "eyJ" => {
                    self.config.jwt
                        && tail
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                }
                "sk-" | "AKIA" | "ghp_" | "github_pat_" | "AIza" => {
                    self.config.api_key
                        && tail
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                }
                _ => false,
            };

            if open {
                earliest = Some(earliest.map_or(start, |cur| cur.min(start)));
            }
        }

        // Also catch partial prefixes right at the end of `text` (useful when tail_bytes is tiny).
        for prefix in SECRET_PREFIXES {
            let enabled = match *prefix {
                "-----BEGIN" => self.config.pem_key,
                "eyJ" => self.config.jwt,
                _ => self.config.api_key,
            };
            if !enabled {
                continue;
            }
            for plen in (1..prefix.len()).rev() {
                let partial = &prefix[..plen];
                if text.ends_with(partial) {
                    let pos = text.len() - plen;
                    if *prefix == "-----BEGIN" {
                        // Do not mistake closing dashes of `-----END ... KEY-----`
                        // or dashes inside an already-seen `-----` run for a new BEGIN marker.
                        if pos > 0 && text.as_bytes()[pos - 1] == b'-' {
                            continue;
                        }
                        if partial.bytes().all(|b| b == b'-') {
                            let line_start = text[..pos].rfind('\n').map_or(0, |i| i + 1);
                            if text[line_start..pos].contains("-----END") {
                                continue;
                            }
                        }
                        // A single trailing `-` in ordinary prose is far too common to trigger holdback.
                        if plen < 2 {
                            continue;
                        }
                        earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
                        break;
                    } else if has_left_token_boundary(text, pos) {
                        earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
                        break;
                    }
                }
            }
        }

        earliest
    }
}

/// Deterministic overlap resolver: prefer highest priority, then longest span,
/// then earliest start offset. Output is sorted ascending by `start`.
pub fn resolve_overlaps(mut candidates: Vec<DetectionMatch>) -> Vec<DetectionMatch> {
    if candidates.len() <= 1 {
        return candidates;
    }

    candidates.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then_with(|| b.len().cmp(&a.len()))
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| Ordering::Equal)
    });

    let mut accepted: Vec<DetectionMatch> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let overlaps = accepted
            .iter()
            .any(|kept| cand.start < kept.end && kept.start < cand.end);
        if !overlaps {
            accepted.push(cand);
        }
    }

    accepted.sort_by_key(|m| m.start);
    accepted
}
