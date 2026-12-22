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

