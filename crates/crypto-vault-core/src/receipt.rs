use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::VaultError;

type HmacSha256 = Hmac<Sha256>;

/// Schema version for tamper-evident consent and audit receipts.
pub const RECEIPT_SCHEMA_VERSION: u8 = 1;
const RECEIPT_DOMAIN_SEPARATOR: &[u8] = b"crypto-vault-rs:consent-receipt:v1";

/// Canonical consent lifecycle or data-subject action (POPIA Section 35 / GDPR Article 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentAction {
    Grant,
    Withdraw,
    Update,
    AccessRequest,
    ErasureRequest,
}

impl ConsentAction {
    fn as_canonical_str(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Withdraw => "withdraw",
            Self::Update => "update",
            Self::AccessRequest => "access_request",
            Self::ErasureRequest => "erasure_request",
        }
    }
}

/// Input payload for generating a tamper-evident SHA-256 consent/audit receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReceiptInput {
    pub receipt_id: String,
    pub tenant_id: String,
    pub subject_blind_index: String,
    pub purpose: String,
    pub legal_basis: String,
    pub action: ConsentAction,
    /// RFC 3339 UTC timestamp string (for example `"2026-12-07T22:58:05Z"`).
    pub timestamp_utc: String,
    /// Optional previous receipt `sha256_hash` for append-only hash chaining.
    pub previous_hash: Option<String>,
    /// Optional canonicalized metadata string (for example canonical JSON).
    pub metadata_canonical: Option<String>,
}

/// Tamper-evident consent/audit receipt with canonical SHA-256 digest and optional HMAC signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReceipt {
    pub schema_version: u8,
    pub receipt_id: String,
    pub tenant_id: String,
    pub subject_blind_index: String,
    pub purpose: String,
    pub legal_basis: String,
    pub action: ConsentAction,
    pub timestamp_utc: String,
    pub previous_hash: Option<String>,
    pub metadata_canonical: Option<String>,
    /// Canonical lowercase hex SHA-256 hash over domain-separated, length-prefixed fields.
    pub sha256_hash: String,
    /// Optional lowercase hex HMAC-SHA256 signature over `sha256_hash`.
    pub hmac_signature: Option<String>,
}

/// Generate a tamper-evident SHA-256 consent/audit receipt.
///
/// If `signing_key` is provided, an HMAC-SHA256 signature over the receipt hash is also attached.
pub fn generate_consent_receipt(
    input: ConsentReceiptInput,
    signing_key: Option<&[u8]>,
) -> Result<ConsentReceipt, VaultError> {
    validate_required("receipt_id", &input.receipt_id)?;
    validate_required("tenant_id", &input.tenant_id)?;
    validate_required("subject_blind_index", &input.subject_blind_index)?;
    validate_required("purpose", &input.purpose)?;
    validate_required("legal_basis", &input.legal_basis)?;
    validate_required("timestamp_utc", &input.timestamp_utc)?;

    let sha256_hash = compute_receipt_hash(
        RECEIPT_SCHEMA_VERSION,
        &input.receipt_id,
        &input.tenant_id,
        &input.subject_blind_index,
        &input.purpose,
        &input.legal_basis,
        input.action,
        &input.timestamp_utc,
        input.previous_hash.as_deref(),
        input.metadata_canonical.as_deref(),
    );

    let hmac_signature = match signing_key {
        Some(key) => {
            if key.is_empty() {
                return Err(VaultError::InvalidInput(
                    "signing key must not be empty".to_string(),
                ));
            }
            Some(compute_receipt_hmac(&sha256_hash, key)?)
        }
        None => None,
    };

    Ok(ConsentReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        receipt_id: input.receipt_id,
        tenant_id: input.tenant_id,
        subject_blind_index: input.subject_blind_index,
        purpose: input.purpose,
        legal_basis: input.legal_basis,
        action: input.action,
        timestamp_utc: input.timestamp_utc,
        previous_hash: input.previous_hash,
        metadata_canonical: input.metadata_canonical,
        sha256_hash,
        hmac_signature,
    })
}

/// Verify a consent/audit receipt's canonical SHA-256 hash and optional HMAC-SHA256 signature.
///
/// Returns `Ok(true)` if valid, `Ok(false)` if tampered, or `Err` on malformed inputs.
pub fn verify_consent_receipt(
    receipt: &ConsentReceipt,
    signing_key: Option<&[u8]>,
) -> Result<bool, VaultError> {
    if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        return Ok(false);
    }

    let expected_hash = compute_receipt_hash(
        receipt.schema_version,
        &receipt.receipt_id,
        &receipt.tenant_id,
        &receipt.subject_blind_index,
        &receipt.purpose,
        &receipt.legal_basis,
        receipt.action,
        &receipt.timestamp_utc,
        receipt.previous_hash.as_deref(),
        receipt.metadata_canonical.as_deref(),
    );

    if !constant_time_eq(expected_hash.as_bytes(), receipt.sha256_hash.as_bytes()) {
        return Ok(false);
    }

    match (signing_key, receipt.hmac_signature.as_deref()) {
        (Some(key), Some(sig)) => {
            if key.is_empty() {
                return Err(VaultError::InvalidInput(
                    "signing key must not be empty".to_string(),
                ));
            }
            let expected_sig = compute_receipt_hmac(&receipt.sha256_hash, key)?;
            Ok(constant_time_eq(expected_sig.as_bytes(), sig.as_bytes()))
        }
        (Some(_), None) => Ok(false),
        (None, _) => Ok(true),
    }
}

/// Verify an ordered chain of consent/audit receipts.
///
/// Each receipt must pass `verify_consent_receipt`, and every receipt after the first
/// must reference the immediately preceding receipt's `sha256_hash` in `previous_hash`.
pub fn verify_receipt_chain(
    receipts: &[ConsentReceipt],
    signing_key: Option<&[u8]>,
) -> Result<bool, VaultError> {
    if receipts.is_empty() {
        return Ok(true);
    }

    for (idx, receipt) in receipts.iter().enumerate() {
        if !verify_consent_receipt(receipt, signing_key)? {
            return Ok(false);
        }
        if idx > 0 {
            let expected_prev = &receipts[idx - 1].sha256_hash;
            match receipt.previous_hash.as_deref() {
                Some(prev) if constant_time_eq(prev.as_bytes(), expected_prev.as_bytes()) => {}
                _ => return Ok(false),
            }
        }
    }

    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn compute_receipt_hash(
    schema_version: u8,
    receipt_id: &str,
    tenant_id: &str,
    subject_blind_index: &str,
    purpose: &str,
    legal_basis: &str,
    action: ConsentAction,
    timestamp_utc: &str,
    previous_hash: Option<&str>,
    metadata_canonical: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(RECEIPT_DOMAIN_SEPARATOR);
    hasher.update([schema_version]);
    update_len_prefixed(&mut hasher, receipt_id.as_bytes());
    update_len_prefixed(&mut hasher, tenant_id.as_bytes());
    update_len_prefixed(&mut hasher, subject_blind_index.as_bytes());
    update_len_prefixed(&mut hasher, purpose.as_bytes());
    update_len_prefixed(&mut hasher, legal_basis.as_bytes());
    update_len_prefixed(&mut hasher, action.as_canonical_str().as_bytes());
    update_len_prefixed(&mut hasher, timestamp_utc.as_bytes());
    update_optional_len_prefixed(&mut hasher, previous_hash.map(str::as_bytes));
    update_optional_len_prefixed(&mut hasher, metadata_canonical.map(str::as_bytes));

    hex::encode(hasher.finalize())
}

fn update_len_prefixed(hasher: &mut Sha256, data: &[u8]) {
    let len = data.len() as u64;
    hasher.update(len.to_be_bytes());
    hasher.update(data);
}

fn update_optional_len_prefixed(hasher: &mut Sha256, data: Option<&[u8]>) {
    match data {
        Some(bytes) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, bytes);
        }
        None => {
            hasher.update([0u8]);
        }
    }
}

fn compute_receipt_hmac(sha256_hash: &str, key: &[u8]) -> Result<String, VaultError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| VaultError::InvalidInput("invalid signing key".to_string()))?;
    mac.update(RECEIPT_DOMAIN_SEPARATOR);
    mac.update(sha256_hash.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn validate_required(field: &str, value: &str) -> Result<(), VaultError> {
    if value.trim().is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "receipt field '{field}' must not be empty"
        )));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
