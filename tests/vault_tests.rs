use streaming_pii_proxy::audit::{AuditAction, AuditDirection, AuditEvent};
use streaming_pii_proxy::detector::RuleKind;
use streaming_pii_proxy::vault::Vault;

#[test]
fn idempotent_repeat_mapping_and_distinct_numbering() {
    let mut vault = Vault::new();

    let s1 = "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH";
    let s2 = "sk-proj-z1Y2x3W4v5U6t7S8r9Q0p1O2n3M4l5";

    let p1 = vault.get_or_insert(RuleKind::ApiKey, s1);
    let p1_again = vault.get_or_insert(RuleKind::ApiKey, s1);
    let p2 = vault.get_or_insert(RuleKind::ApiKey, s2);
    let email = vault.get_or_insert(RuleKind::Email, "alice@example.test");

    assert_eq!(p1, "<API_KEY_1>");
    assert_eq!(p1_again, "<API_KEY_1>");
    assert_eq!(p2, "<API_KEY_2>");
    assert_eq!(email, "<EMAIL_1>");
    assert_eq!(vault.len(), 3);
}

#[test]
fn restore_hits_and_misses() {
    let mut vault = Vault::new();
    let secret = "alice.synthetic@example.test";
    let ph = vault.get_or_insert(RuleKind::Email, secret);

    assert_eq!(vault.restore(&ph), Some(secret));
    assert_eq!(vault.restore("<EMAIL_99>"), None);
    assert_eq!(vault.restore("<API_KEY_1>"), None);
}

#[test]
fn separate_vaults_are_isolated() {
    let mut v1 = Vault::new();
    let mut v2 = Vault::new();

    let ph1 = v1.get_or_insert(RuleKind::Email, "one@example.test");
    let ph2 = v2.get_or_insert(RuleKind::Email, "two@example.test");

    assert_eq!(ph1, "<EMAIL_1>");
    assert_eq!(ph2, "<EMAIL_1>");
    assert_eq!(v1.restore(&ph1), Some("one@example.test"));
    assert_eq!(v2.restore(&ph2), Some("two@example.test"));
}

#[test]
fn all_rule_kinds_format_expected_placeholders() {
    let mut vault = Vault::new();
    let expected = [
        (RuleKind::PemKey, "<PEM_KEY_1>"),
        (RuleKind::Jwt, "<JWT_1>"),
        (RuleKind::ApiKey, "<API_KEY_1>"),
        (RuleKind::Email, "<EMAIL_1>"),
        (RuleKind::Card, "<CARD_1>"),
        (RuleKind::Phone, "<PHONE_1>"),
        (RuleKind::Ipv4, "<IPV4_1>"),
    ];

    for (kind, want) in expected {
        let val = format!("synthetic-{}", kind.as_str());
        assert_eq!(vault.get_or_insert(kind, &val), want);
    }
}

#[test]
fn audit_event_json_contains_metadata_only_never_raw_secret() {
    let raw_secret = "sk-proj-ULTRASECRET9x8y7z6w5v4u3t2s1r0";
    let event = AuditEvent::new(
        "req-1234",
        AuditDirection::Out,
        RuleKind::ApiKey,
        AuditAction::Redacted,
        42,
        raw_secret.len(),
        17,
    );

    let json = serde_json::to_string(&event).unwrap();
    assert!(!json.contains(raw_secret));
    assert!(json.contains("\"request_id\":\"req-1234\""));
    assert!(json.contains("\"direction\":\"out\""));
    assert!(json.contains("\"rule_type\":\"api_key\""));
    assert!(json.contains("\"action\":\"redacted\""));
    assert!(json.contains("\"byte_offset\":42"));
    assert!(json.contains(&format!("\"match_len\":{}", raw_secret.len())));
    assert!(json.contains("\"latency_us\":17"));
}
