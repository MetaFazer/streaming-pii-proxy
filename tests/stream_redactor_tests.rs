use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use streaming_pii_proxy::audit::AuditDirection;
use streaming_pii_proxy::config::{HoldbackConfig, RedactMode, RuleConfig};
use streaming_pii_proxy::detector::{DetectionPipeline, RuleKind};
use streaming_pii_proxy::stream_redactor::StreamRedactor;
use streaming_pii_proxy::vault::Vault;

fn pipeline() -> Arc<DetectionPipeline> {
    Arc::new(DetectionPipeline::new(RuleConfig::default()).unwrap())
}

fn run_stream(
    pipe: Arc<DetectionPipeline>,
    chunks: &[&str],
    holdback: HoldbackConfig,
) -> String {
    let mut r = StreamRedactor::new(
        pipe,
        Vault::new(),
        holdback,
        RedactMode::Redact,
        AuditDirection::Out,
        "test-req",
        false,
    );
    let mut out = String::new();
    for ch in chunks {
        out.push_str(&r.push(ch));
    }
    out.push_str(&r.flush());
    out
}

fn run_full(pipe: Arc<DetectionPipeline>, text: &str, holdback: HoldbackConfig) -> String {
    let mut r = StreamRedactor::new(
        pipe,
        Vault::new(),
        holdback,
        RedactMode::Redact,
        AuditDirection::Out,
        "test-req",
        false,
    );
    r.redact_full(text)
}

fn synthetic_cases() -> Vec<(&'static str, String)> {
    vec![
        (
            "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH",
            "Before text sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH and after text.".to_string(),
        ),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c ok".to_string(),
        ),
        (
            "4532-0151-1283-0366",
            "Pay using card 4532-0151-1283-0366 tomorrow morning.".to_string(),
        ),
        (
            "alice.synthetic@example.test",
            "Send invoice to alice.synthetic@example.test immediately.".to_string(),
        ),
        (
            "+1-415-555-0199",
            "Call +1-415-555-0199 for synthetic support.".to_string(),
        ),
        (
            "10.24.18.92",
            "Server lives at 10.24.18.92 behind NAT.".to_string(),
        ),
        (
            "MIIEowIBAAKCAQEAsyntheticFakeKeyBody",
            "Key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsyntheticFakeKeyBody\n-----END RSA PRIVATE KEY-----\nDone.".to_string(),
        ),
    ]
}

#[test]
fn exhaustive_chunk_splits_match_full_and_never_leak() {
    let pipe = pipeline();
    let holdback = HoldbackConfig::default();

    for (secret, text) in synthetic_cases() {
        let expected = run_full(Arc::clone(&pipe), &text, holdback);
        assert!(
            !expected.contains(secret),
            "full redaction leaked secret: {secret}"
        );

        let chars: Vec<char> = text.chars().collect();

        // 1. Single-character chunks.
        let single_owned: Vec<String> = chars.iter().map(|c| c.to_string()).collect();
        let single_refs: Vec<&str> = single_owned.iter().map(String::as_str).collect();
        let got = run_stream(Arc::clone(&pipe), &single_refs, holdback);
        assert!(!got.contains(secret), "1-char split leaked {secret}");
        assert_eq!(got, expected, "1-char split mismatch");

        // 2. Every single 2-way char-boundary split.
        let boundaries: Vec<usize> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(text.len()))
            .collect();
        for &b in &boundaries {
            let got = run_stream(Arc::clone(&pipe), &[&text[..b], &text[b..]], holdback);
            assert!(!got.contains(secret), "2-way split @{b} leaked {secret}");
            assert_eq!(got, expected, "2-way split @{b} mismatch");
        }

        // 3. Fixed chunk sizes (2, 3, 7, 16, 64 chars).
        for size in [2usize, 3, 7, 16, 64] {
            let chunks: Vec<String> = chars
                .chunks(size)
                .map(|c| c.iter().collect::<String>())
                .collect();
            let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
            let got = run_stream(Arc::clone(&pipe), &refs, holdback);
            assert!(!got.contains(secret), "size={size} leaked {secret}");
            assert_eq!(got, expected, "size={size} mismatch");
        }

        // 4. 500 seeded random chunking schedules.
        let mut rng = StdRng::seed_from_u64(0x5EED_BEEF_1234);
        for iter in 0..500 {
            let mut pos = 0usize;
            let mut parts: Vec<String> = Vec::new();
            while pos < chars.len() {
                let step = rng.random_range(1..=12usize);
                let end = (pos + step).min(chars.len());
                parts.push(chars[pos..end].iter().collect());
                pos = end;
            }
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            let got = run_stream(Arc::clone(&pipe), &refs, holdback);
            assert!(!got.contains(secret), "rng iter={iter} leaked {secret}");
            assert_eq!(got, expected, "rng iter={iter} mismatch");
        }
    }
}

#[test]
fn utf8_multibyte_boundaries_never_panic() {
    let pipe = pipeline();
    let secret = "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH";
    let text = format!("🔑🚀नमस्ते{secret}你好世界🎉");
    let holdback = HoldbackConfig {
        tail_bytes: 5, // deliberately tiny to force mid-char slicing attempts
        max_hold_bytes: 1024,
    };

    let expected = run_full(Arc::clone(&pipe), &text, holdback);
    assert!(!expected.contains(secret));

    let single_owned: Vec<String> = text.chars().map(|c| c.to_string()).collect();
    let refs: Vec<&str> = single_owned.iter().map(String::as_str).collect();
    let got = run_stream(Arc::clone(&pipe), &refs, holdback);

    assert!(!got.contains(secret));
    assert_eq!(got, expected);
}

#[test]
fn restore_mode_restores_split_placeholder_and_redacts_new_secret() {
    let pipe = pipeline();
    let mut vault = Vault::new();
    let orig_key = "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH";
    let new_leak = "sk-proj-z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5";
    let ph = vault.get_or_insert(RuleKind::ApiKey, orig_key);
    assert_eq!(ph, "<API_KEY_1>");

    let mut r = StreamRedactor::new(
        pipe,
        vault,
        HoldbackConfig::default(),
        RedactMode::Restore,
        AuditDirection::Out,
        "restore-req",
        false,
    );

    let chunks = [
        "Using ",
        "<AP",
        "I_K",
        "EY_1>",
        " and leaked ",
        "sk-proj-z9Y8",
        "x7W6v5U4t3S2r1Q0p9O8n7M6l5",
        " end.",
    ];
    let mut out = String::new();
    for ch in chunks {
        out.push_str(&r.push(ch));
    }
    out.push_str(&r.flush());

    assert!(out.contains(orig_key), "expected restored original key: {out}");
    assert!(!out.contains("<API_KEY_1>"), "placeholder should be restored: {out}");
    assert!(!out.contains(new_leak), "new leaked key must be redacted: {out}");
    assert!(out.contains("<API_KEY_2>"), "new key should become <API_KEY_2>: {out}");
    assert_eq!(r.stats().restored_count, 1);
    assert_eq!(r.stats().redacted_count, 1);
}

#[test]
fn unbounded_unclosed_pem_triggers_fail_closed_cap() {
    let pipe = pipeline();
    let holdback = HoldbackConfig {
        tail_bytes: 64,
        max_hold_bytes: 512,
    };

    let mut r = StreamRedactor::new(
        pipe,
        Vault::new(),
        holdback,
        RedactMode::Redact,
        AuditDirection::Out,
        "cap-req",
        false,
    );

    let mut out = String::new();
    out.push_str(&r.push("Prefix -----BEGIN PRIVATE KEY-----\n"));
    let body_chunk = "MIIEFAKEKEYBODY1234567890abcdef".repeat(4); // 124 bytes
    for _ in 0..90 {
        out.push_str(&r.push(&body_chunk));
        assert!(
            r.buffered_len() <= holdback.max_hold_bytes + body_chunk.len(),
            "buffer grew unbounded: {}",
            r.buffered_len()
        );
    }
    out.push_str(&r.flush());

    assert!(out.contains("<PEM_KEY_TRUNCATED>"), "expected truncated marker: {out}");
    assert!(!out.contains("MIIEFAKEKEYBODY"), "raw PEM body must never leak");
    assert_eq!(r.stats().truncated_count, 1);
}
