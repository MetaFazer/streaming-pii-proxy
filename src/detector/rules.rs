use aho_corasick::{AhoCorasick, MatchKind};
use regex_automata::meta::Regex;

use crate::error::ProxyError;

/// Secret prefixes indexed by the fast `aho-corasick` automaton.
pub const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "AKIA",
    "ghp_",
    "github_pat_",
    "AIza",
    "eyJ",
    "-----BEGIN",
];

/// Compiled linear-time detection automata and regexes.
#[derive(Debug)]
pub struct CompiledRules {
    pub prefix_automaton: AhoCorasick,
    pub api_key: Regex,
    pub jwt: Regex,
    pub pem_key: Regex,
    pub email: Regex,
    pub card: Regex,
    pub phone: Regex,
    pub ipv4: Regex,
}

impl CompiledRules {
    pub fn build() -> Result<Self, ProxyError> {
        let prefix_automaton = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(SECRET_PREFIXES)
            .map_err(|e| ProxyError::DetectorBuild(format!("aho-corasick build failed: {e}")))?;

        let api_key = compile(
            "api_key",
            r"sk-[A-Za-z0-9_\-]{12,}|github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_\-]{20,}|AKIA[0-9A-Z]{16}",
        )?;

        let jwt = compile(
            "jwt",
            r"eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{8,}",
        )?;

        // Match standard PEM private key blocks across newlines using linear-time non-greedy scan.
        let pem_key = compile(
            "pem_key",
            r"(?s)-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----",
        )?;

        let email = compile(
            "email",
            r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}",
        )?;

        // 13-19 digits with optional single spaces or hyphens between digits.
        let card = compile("card", r"[0-9](?:[ \-]?[0-9]){12,18}")?;

        // International E.164 / formatted numbers and 10-digit North American patterns.
        let phone = compile(
            "phone",
            r"\+[1-9][0-9]{0,2}[ .\-]?\(?[0-9]{2,4}\)?[ .\-][0-9]{3,4}[ .\-]?[0-9]{3,4}|\+[1-9][0-9]{9,14}|(?:\+?1[ .\-])?\([0-9]{3}\)[ .\-]?[0-9]{3}[ .\-][0-9]{4}|[0-9]{3}[ .\-][0-9]{3}[ .\-][0-9]{4}",
        )?;

        let ipv4 = compile("ipv4", r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")?;

        Ok(Self {
            prefix_automaton,
            api_key,
            jwt,
            pem_key,
            email,
            card,
            phone,
            ipv4,
        })
    }
}

fn compile(name: &str, pattern: &str) -> Result<Regex, ProxyError> {
    Regex::new(pattern).map_err(|e| ProxyError::DetectorBuild(format!("rule '{name}': {e}")))
}

/// True if the byte immediately before `start` is not ASCII alphanumeric or `_`.
/// Prevents matching `sk-` inside `task-` or `AKIA` inside `fakeAKIA`.
pub fn has_left_token_boundary(text: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = text.as_bytes()[start - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

/// True if the byte immediately after `end` is not ASCII alphanumeric or `_`.
pub fn has_right_token_boundary(text: &str, end: usize) -> bool {
    if end >= text.len() {
        return true;
    }
    let next = text.as_bytes()[end];
    !(next.is_ascii_alphanumeric() || next == b'_')
}

/// Strict boundary for numeric spans (cards, phones, IPv4) rejecting adjacent
/// ASCII alphanumeric characters, dots (for versions/IPs), or hyphens (for UUIDs).
pub fn has_numeric_boundary(text: &str, start: usize, end: usize, disallow_dot: bool) -> bool {
    if start > 0 {
        let prev = text.as_bytes()[start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'-' || prev == b'_' || (disallow_dot && prev == b'.') {
            return false;
        }
    }
    if end < text.len() {
        let next = text.as_bytes()[end];
        if next.is_ascii_alphanumeric() || next == b'-' || next == b'_' || (disallow_dot && next == b'.') {
            return false;
        }
    }
    true
}

/// Checks if an email match has safe surrounding boundaries (not embedded in
/// a longer alphanumeric token or immediately adjacent to another `@`).
pub fn has_email_boundary(text: &str, start: usize, end: usize) -> bool {
    if start > 0 {
        let prev = text.as_bytes()[start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'@' || prev == b'.' {
            return false;
        }
    }
    if end < text.len() {
        let next = text.as_bytes()[end];
        if next.is_ascii_alphanumeric() || next == b'@' || next == b'-' {
            return false;
        }
    }
    true
}
