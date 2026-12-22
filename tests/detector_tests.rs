use streaming_pii_proxy::config::RuleConfig;
use streaming_pii_proxy::detector::validators::{is_valid_ipv4, luhn_check, shannon_entropy};
use streaming_pii_proxy::detector::{DetectionPipeline, RuleKind};

fn default_pipeline() -> DetectionPipeline {
    DetectionPipeline::new(RuleConfig::default()).unwrap()
}

fn raw_pipeline() -> DetectionPipeline {
    DetectionPipeline::new(RuleConfig {
        use_validators: false,
        ..RuleConfig::default()
    })
    .unwrap()
}

#[test]
fn luhn_validation_accepts_valid_synthetic_and_rejects_invalid() {
    assert!(luhn_check("4532 0151 1283 0366"));
    assert!(luhn_check("4532-0151-1283-0366"));
    assert!(luhn_check("4111111111111111"));
    assert!(luhn_check("378282246310005"));

    assert!(!luhn_check("4532 0151 1283 0367")); // bad check digit
    assert!(!luhn_check("4111111111111112"));
    assert!(!luhn_check("0000-0000-0000-0000")); // all identical
    assert!(!luhn_check("123456789012")); // too short
    assert!(!luhn_check("41111111111111111111")); // too long
    assert!(!luhn_check("4111 1111 1111 111a")); // non-digit
}

#[test]
fn entropy_scoring_distinguishes_random_and_repetitive() {
    assert_eq!(shannon_entropy(""), 0.0);
    assert!(shannon_entropy("aaaaaaaaaaaa") < 0.1);
    assert!(shannon_entropy("abababababab") < 1.1);
    assert!(shannon_entropy("a8F3kL9mQ2xR7vN4pT6wZ1bC") > 4.0);
}

#[test]
fn ipv4_validation_rejects_out_of_range_octets() {
    assert!(is_valid_ipv4("192.168.1.10"));
    assert!(is_valid_ipv4("0.0.0.0"));
    assert!(is_valid_ipv4("255.255.255.255"));

    assert!(!is_valid_ipv4("999.1.1.1"));
    assert!(!is_valid_ipv4("256.0.0.1"));
    assert!(!is_valid_ipv4("1.2.3"));
    assert!(!is_valid_ipv4("1.2.3.4.5"));
}

#[test]
fn detects_every_rule_kind_with_synthetic_data() {
    let p = default_pipeline();

    let api_key = "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH";
    let ghp = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    let gpat = "github_pat_11AA22BB33CC44DD55EE_f6G7h8I9j0K1l2M3n4";
    let google = "AIzaSyD4kL9mQ2xR7vN4pT6wZ1bC5dE0gH3jK8";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsyntheticFakeKeyBody\n-----END RSA PRIVATE KEY-----";
    let email = "alice.synthetic@example.test";
    let card = "4532-0151-1283-0366";
    let phone = "+1-415-555-0199";
    let ipv4 = "10.24.18.92";

    let text = format!(
        "k1={api_key} k2={ghp} k3={gpat} k4={google} k5={aws} jwt={jwt}\n{pem}\nem={email} cc={card} ph={phone} ip={ipv4}"
    );

    let matches = p.scan(&text);
    let kinds: Vec<RuleKind> = matches.iter().map(|m| m.kind).collect();

    assert_eq!(kinds.iter().filter(|&&k| k == RuleKind::ApiKey).count(), 5);
    assert!(kinds.contains(&RuleKind::Jwt));
    assert!(kinds.contains(&RuleKind::PemKey));
    assert!(kinds.contains(&RuleKind::Email));
    assert!(kinds.contains(&RuleKind::Card));
    assert!(kinds.contains(&RuleKind::Phone));
    assert!(kinds.contains(&RuleKind::Ipv4));

    // Assert strictly non-overlapping and sorted.
    for win in matches.windows(2) {
        assert!(win[0].end <= win[1].start);
    }
}

#[test]
fn rejects_decoys_and_false_positives() {
    let p = default_pipeline();
    let raw = raw_pipeline();

    let decoys = [
        "wearing an sk-shirt today",
        "tracking order 4532-0151-1283-0367 now",
        "bad ip 999.1.1.1 and 256.10.1.1",
        "task-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH",
        "version 2026-12-23 at 14:30:05",
        "uuid 550e8400-e29b-41d4-a716-446655440000",
        "low entropy sk-aaaaaaaaaaaaaaaaaaaa",
        "phrase sk-my-demo-variable-here",
        "phrase sk-test-token-example",
    ];

    for d in decoys {
        let m = p.scan(d);
        assert!(m.is_empty(), "expected no match for '{d}', got: {m:?}");
    }

    // Confirm raw pipeline *does* flag invalid Luhn and low-entropy key for ablation.
    assert!(!raw.scan("4532-0151-1283-0367").is_empty());
    assert!(!raw.scan("sk-my-demo-variable-here").is_empty());
    assert!(!raw.scan("999.1.1.1").is_empty());
}

#[test]
fn unicode_safety_around_matches() {
    let p = default_pipeline();
    let text = "🔑नमस्ते sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH 🚀你好 alice@example.test";
    let matches = p.scan(text);
    assert_eq!(matches.len(), 2);
    assert_eq!(
        &text[matches[0].start..matches[0].end],
        "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH"
    );
    assert_eq!(
        &text[matches[1].start..matches[1].end],
        "alice@example.test"
    );
}

#[test]
fn open_prefix_detection_tracks_unclosed_candidates() {
    let p = default_pipeline();
    assert_eq!(
        p.has_open_prefix("hello -----BEGIN PRIVATE KEY-----\nMIIE"),
        Some(6)
    );
    assert_eq!(
        p.has_open_prefix(
            "done -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
        ),
        None
    );
    assert_eq!(p.has_open_prefix("token sk-proj-abc12"), Some(6));
    assert_eq!(p.has_open_prefix("word task-abc123456"), None);
    assert_eq!(p.has_open_prefix("done sk-proj-abc12 next"), None);
    assert_eq!(p.has_open_prefix("jwt eyJhbGciOi"), Some(4));
    assert_eq!(p.has_open_prefix("end -----BEG"), Some(4));
}

#[test]
fn rule_toggles_disable_individual_rules() {
    let p = DetectionPipeline::new(RuleConfig {
        ipv4: false,
        email: false,
        ..RuleConfig::default()
    })
    .unwrap();
    assert!(p.scan("host 192.168.1.1 email a@b.co").is_empty());
}
