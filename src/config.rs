use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ProxyError;

/// Controls whether placeholders emitted inbound are restored outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RedactMode {
    /// Replace detected sensitive values with placeholders in both directions.
    #[default]
    Redact,
    /// Replace sensitive values inbound, restore known placeholders outbound,
    /// while still redacting any newly leaked sensitive values from upstream.
    Restore,
}

impl RedactMode {
    /// Parse a redaction mode string (case-insensitive) from CLI or HTTP header.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "redact" => Some(Self::Redact),
            "restore" => Some(Self::Restore),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Redact => "redact",
            Self::Restore => "restore",
        }
    }
}

/// Two-tier holdback buffer limits for streaming redaction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct HoldbackConfig {
    /// Tier-1 trailing byte window kept buffered for bounded rules (UTF-8 aligned).
    pub tail_bytes: usize,
    /// Hard cap for Tier-2 open-prefix candidates (e.g., unclosed PEM/JWT/API keys).
    pub max_hold_bytes: usize,
}

impl Default for HoldbackConfig {
    fn default() -> Self {
        Self {
            tail_bytes: 128,
            max_hold_bytes: 4096,
        }
    }
}

/// Per-rule detection toggles and validator settings.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleConfig {
    pub api_key: bool,
    pub jwt: bool,
    pub pem_key: bool,
    pub email: bool,
    pub card: bool,
    pub phone: bool,
    pub ipv4: bool,
    /// Enable Luhn card checksum and Shannon entropy filtering to reduce false positives.
    pub use_validators: bool,
    /// Minimum Shannon entropy (bits/char) for variable-length secret tokens.
    pub min_entropy: f64,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            api_key: true,
            jwt: true,
            pem_key: true,
            email: true,
            card: true,
            phone: true,
            ipv4: true,
            use_validators: true,
            min_entropy: 3.2,
        }
    }
}

/// Top-level runtime configuration for `streaming-pii-proxy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub mode: RedactMode,
    pub request_timeout_secs: u64,
    pub audit_enabled: bool,
    pub holdback: HoldbackConfig,
    pub rules: RuleConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".to_string(),
            upstream_url: "http://127.0.0.1:8001".to_string(),
            mode: RedactMode::Redact,
            request_timeout_secs: 120,
            audit_enabled: true,
            holdback: HoldbackConfig::default(),
            rules: RuleConfig::default(),
        }
    }
}

impl ProxyConfig {
    /// Load configuration from a TOML file and validate invariants.
    pub fn from_file(path: &Path) -> Result<Self, ProxyError> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate bounds and configuration consistency.
    pub fn validate(&self) -> Result<(), ProxyError> {
        if self.listen_addr.trim().is_empty() {
            return Err(ProxyError::Config("listen_addr must not be empty".into()));
        }
        if self.upstream_url.trim().is_empty() {
            return Err(ProxyError::Config("upstream_url must not be empty".into()));
        }
        if self.holdback.max_hold_bytes < self.holdback.tail_bytes {
            return Err(ProxyError::Config(
                "holdback.max_hold_bytes must be >= holdback.tail_bytes".into(),
            ));
        }
        if self.holdback.max_hold_bytes == 0 {
            return Err(ProxyError::Config(
                "holdback.max_hold_bytes must be > 0".into(),
            ));
        }
        if !self.rules.min_entropy.is_finite() || self.rules.min_entropy < 0.0 {
            return Err(ProxyError::Config(
                "rules.min_entropy must be a finite non-negative number".into(),
            ));
        }
        Ok(())
    }
}
