use thiserror::Error;

/// Errors returned by `crypto-vault-core` operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// Key material did not match the required 32-byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Requested key identifier does not exist in the key ring.
    #[error("key id not found in key ring: {0}")]
    KeyNotFound(String),

    /// Attempted to register a duplicate key identifier in the key ring.
    #[error("duplicate key id in key ring: {0}")]
    DuplicateKeyId(String),

    /// Key identifier is empty or contains forbidden delimiter characters.
    #[error("invalid key id: {0}")]
    InvalidKeyId(String),

    /// Authenticated encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,

    /// Authenticated decryption failed (invalid key, tampered ciphertext, or AAD mismatch).
    #[error("decryption failed: authentication tag or AAD mismatch")]
    DecryptionFailed,

    /// Envelope structure, version, algorithm, or base64 encoding is invalid.
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),

    /// Argon2id key derivation failed.
    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    /// Input validation error (for example empty pepper, short salt, or empty required field).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// UTF-8 decoding error on decrypted string payload.
    #[error("utf-8 decoding failed: {0}")]
    InvalidUtf8(String),

    /// Consent receipt hash or signature verification failed.
    #[error("consent receipt verification failed: {0}")]
    ReceiptVerificationFailed(String),
}
