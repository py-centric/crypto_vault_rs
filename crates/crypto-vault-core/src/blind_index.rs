use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::error::VaultError;

type HmacSha256 = Hmac<Sha256>;

/// Canonicalize a PII string before computing a deterministic blind index:
/// trims outer whitespace, collapses internal whitespace runs to a single ASCII space,
/// and folds Unicode characters to lowercase.
pub fn normalize_for_blind_index(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    let mut in_ws = false;

    for ch in value.trim().chars() {
        if ch.is_whitespace() {
            if !in_ws {
                normalized.push(' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            for lc in ch.to_lowercase() {
                normalized.push(lc);
            }
        }
    }

    normalized
}

/// Compute a deterministic, normalized HMAC-SHA256 blind index (64-char lowercase hex).
///
/// Designed for exact-match equality lookups on encrypted PII columns without storing
/// plaintext values. The `pepper` must be a non-empty secret held outside the database.
pub fn hmac_sha256_blind_index(value: &str, pepper: &[u8]) -> Result<String, VaultError> {
    if pepper.is_empty() {
        return Err(VaultError::InvalidInput(
            "blind index pepper must not be empty".to_string(),
        ));
    }

    let normalized = normalize_for_blind_index(value);
    if normalized.is_empty() {
        return Err(VaultError::InvalidInput(
            "blind index value must not be empty after normalization".to_string(),
        ));
    }

    let mut mac = HmacSha256::new_from_slice(pepper)
        .map_err(|_| VaultError::InvalidInput("invalid HMAC key".to_string()))?;
    mac.update(normalized.as_bytes());
    let digest = mac.finalize().into_bytes();
    Ok(hex::encode(digest))
}
