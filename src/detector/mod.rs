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

