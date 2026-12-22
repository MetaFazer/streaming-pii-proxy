use std::collections::HashMap;

/// Validate a payment card candidate using the Luhn mod-10 checksum.
///
/// Strips ASCII spaces and hyphens, rejects any other non-digit character,
/// enforces length in `13..=19`, rejects all-identical digits (e.g. zeros),
/// and verifies the mod-10 check digit.
pub fn luhn_check(candidate: &str) -> bool {
    let mut digits = [0u8; 19];
    let mut len = 0usize;

    for b in candidate.bytes() {
        match b {
            b' ' | b'-' => continue,
            b'0'..=b'9' => {
                if len >= 19 {
                    return false;
                }
                digits[len] = b - b'0';
                len += 1;
            }
            _ => return false,
        }
    }

    if !(13..=19).contains(&len) {
        return false;
    }

    if digits[..len].iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for &d in digits[..len].iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }

    sum.is_multiple_of(10)
}

/// Compute Shannon entropy in bits per Unicode scalar value (`char`).
///
/// Returns `0.0` for an empty string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }

    if total == 0 {
        return 0.0;
    }

    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for count in counts.into_values() {
        let p = count as f64 / total_f;
        entropy -= p * p.log2();
    }
    entropy
}

/// Returns the variable secret payload after a known API key prefix,
/// used so static prefixes do not artificially inflate Shannon entropy.
pub fn api_key_payload(token: &str) -> &str {
    const PREFIXES: &[&str] = &[
        "sk-proj-",
        "sk-live-",
        "sk-test-",
        "sk-ant-",
        "sk-",
        "github_pat_",
        "ghp_",
        "AIza",
        "AKIA",
    ];
    for prefix in PREFIXES {
        if let Some(rest) = token.strip_prefix(prefix) {
            return rest;
        }
    }
    token
}

/// Validates that a candidate IPv4 dotted-quad has four octets in `0..=255`.
pub fn is_valid_ipv4(candidate: &str) -> bool {
    let mut count = 0usize;
    for part in candidate.split('.') {
        count += 1;
        if count > 4 || part.is_empty() || part.len() > 3 {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

/// Checks whether a candidate variable-length API key meets the minimum
/// Shannon entropy threshold (and avoids purely alphabetic low-signal decoys).
pub fn is_high_entropy_key(token: &str, min_entropy: f64) -> bool {
    let payload = api_key_payload(token);
    if payload.len() < 12 {
        return false;
    }
    if shannon_entropy(payload) < min_entropy {
        return false;
    }
    // Require at least one digit or uppercase+lowercase mix in variable-length keys
    // so English hyphenated phrases like "sk-test-token-example" are filtered out.
    if token.starts_with("sk-") {
        let has_digit = payload.bytes().any(|b| b.is_ascii_digit());
        let has_upper = payload.bytes().any(|b| b.is_ascii_uppercase());
        return has_digit || has_upper;
    }
    true
}
