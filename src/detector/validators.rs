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

