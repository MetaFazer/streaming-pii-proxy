use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use zeroize::{Zeroize, Zeroizing};

use crate::detector::RuleKind;

/// Owned secret key backed by `Zeroizing<String>` that supports zero-allocation `&str` lookup.
#[derive(Clone, Eq)]
struct SecretKey(Zeroizing<String>);

impl SecretKey {
    fn new(secret: &str) -> Self {
        Self(Zeroizing::new(secret.to_string()))
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Hash for SecretKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Borrow<str> for SecretKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

/// Per-request reversible placeholder vault.
///
/// Stores raw secret values inside `zeroize::Zeroizing<String>` and explicitly
/// zeroizes and clears stored buffers on `Drop`.
///
/// # Memory Hygiene Boundary
/// Zeroizing owned `Vault` buffers reduces lifetime in process heap memory, but
/// cannot guarantee erasure of transient copies made by the OS, allocator free
/// lists, JSON parsers, TLS/HTTP buffers, or upstream/downstream sockets.
#[derive(Default)]
pub struct Vault {
    secret_to_placeholder: HashMap<SecretKey, String>,
    placeholder_to_secret: HashMap<String, Zeroizing<String>>,
    counters: HashMap<RuleKind, u64>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the existing placeholder for `secret` within this request, or
    /// allocates a new monotonic placeholder like `<API_KEY_1>`.
    pub fn get_or_insert(&mut self, kind: RuleKind, secret: &str) -> String {
        if let Some(existing) = self.secret_to_placeholder.get(secret) {
            return existing.clone();
        }

        let next_id = self.counters.entry(kind).or_insert(0);
        *next_id += 1;
        let placeholder = format!("<{}_{}>", kind.placeholder_prefix(), *next_id);

        self.secret_to_placeholder
            .insert(SecretKey::new(secret), placeholder.clone());
        self.placeholder_to_secret
            .insert(placeholder.clone(), Zeroizing::new(secret.to_string()));

        placeholder
    }

    /// Looks up the original secret for a placeholder issued in this request.
    pub fn restore(&self, placeholder: &str) -> Option<&str> {
        self.placeholder_to_secret
            .get(placeholder)
            .map(|s| s.as_str())
    }

    /// Number of unique secrets tracked in this request vault.
    pub fn len(&self) -> usize {
        self.placeholder_to_secret.len()
    }

    pub fn is_empty(&self) -> bool {
        self.placeholder_to_secret.is_empty()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        for value in self.placeholder_to_secret.values_mut() {
            value.zeroize();
        }
        self.placeholder_to_secret.clear();
        // Draining `secret_to_placeholder` drops every `SecretKey(Zeroizing<String>)`,
        // zeroizing each owned secret buffer immediately.
        self.secret_to_placeholder.clear();
        self.counters.clear();
    }
}
