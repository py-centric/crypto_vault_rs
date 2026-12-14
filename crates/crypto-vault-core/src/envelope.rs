use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;

/// Required symmetric key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;
/// Required XChaCha20-Poly1305 nonce length in bytes (192 bits).
pub const NONCE_LEN: usize = 24;
/// Current envelope format version.
pub const ENVELOPE_VERSION: u8 = 1;
/// Canonical AEAD algorithm identifier.
pub const ALGORITHM_XCHACHA20_POLY1305: &str = "XChaCha20-Poly1305";

/// 256-bit symmetric key wrapper that zeroizes its raw bytes on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyMaterial {
    bytes: [u8; KEY_LEN],
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial([REDACTED])")
    }
}

impl KeyMaterial {
    /// Construct a `KeyMaterial` from an exact 32-byte array.
    pub fn from_array(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Construct a `KeyMaterial` from a byte slice, returning an error if the length is not 32 bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, VaultError> {
        let arr: [u8; KEY_LEN] = slice.try_into().map_err(|_| VaultError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: slice.len(),
        })?;
        Ok(Self { bytes: arr })
    }

    /// Generate a cryptographically random 32-byte key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Expose the underlying 32-byte key slice.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

/// Versioned authenticated encryption envelope for database and wire storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    /// Format version (currently `1`).
    pub version: u8,
    /// AEAD algorithm identifier (`"XChaCha20-Poly1305"`).
    pub algorithm: String,
    /// Key identifier in the rotation ring that produced this ciphertext.
    pub key_id: String,
    /// URL-safe base64 (no padding) encoded 24-byte random nonce.
    pub nonce_b64: String,
    /// URL-safe base64 (no padding) encoded ciphertext with Poly1305 tag.
    pub ciphertext_b64: String,
}

impl EncryptedEnvelope {
    /// Serialize the envelope into a compact single-column token:
    /// `v1:<key_id>:<nonce_b64>:<ciphertext_b64>`.
    pub fn to_compact_token(&self) -> String {
        format!(
            "v{}:{}:{}:{}",
            self.version, self.key_id, self.nonce_b64, self.ciphertext_b64
        )
    }

    /// Parse a compact single-column token back into an `EncryptedEnvelope`.
    pub fn from_compact_token(token: &str) -> Result<Self, VaultError> {
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 4 {
            return Err(VaultError::InvalidEnvelope(
                "compact token must have 4 colon-separated segments".to_string(),
            ));
        }

        let version_str = parts[0].strip_prefix('v').ok_or_else(|| {
            VaultError::InvalidEnvelope(
                "compact token must start with version prefix 'v'".to_string(),
            )
        })?;
        let version: u8 = version_str.parse().map_err(|_| {
            VaultError::InvalidEnvelope(format!("invalid version segment: {}", parts[0]))
        })?;
        if version != ENVELOPE_VERSION {
            return Err(VaultError::InvalidEnvelope(format!(
                "unsupported envelope version: {version}"
            )));
        }

        validate_key_id(parts[1])?;
        if parts[2].is_empty() || parts[3].is_empty() {
            return Err(VaultError::InvalidEnvelope(
                "nonce and ciphertext segments must be non-empty".to_string(),
            ));
        }

        Ok(Self {
            version,
            algorithm: ALGORITHM_XCHACHA20_POLY1305.to_string(),
            key_id: parts[1].to_string(),
            nonce_b64: parts[2].to_string(),
            ciphertext_b64: parts[3].to_string(),
        })
    }
}

/// Multi-key rotation ring for XChaCha20-Poly1305 authenticated envelope encryption.
///
/// New encryptions always use `active_key_id`, while decryption looks up the key
/// referenced by `envelope.key_id`, allowing seamless zero-downtime key rotation.
#[derive(Debug, Clone)]
pub struct KeyRing {
    active_key_id: String,
    keys: BTreeMap<String, KeyMaterial>,
}

impl KeyRing {
    /// Create a new key ring with a single active key.
    pub fn new(active_key_id: impl Into<String>, key: KeyMaterial) -> Result<Self, VaultError> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;

        let mut keys = BTreeMap::new();
        keys.insert(active_key_id.clone(), key);
        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Add a secondary (historical or staged) key to the ring without changing the active key.
    pub fn add_key(
        &mut self,
        key_id: impl Into<String>,
        key: KeyMaterial,
    ) -> Result<(), VaultError> {
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        if self.keys.contains_key(&key_id) {
            return Err(VaultError::DuplicateKeyId(key_id));
        }
        self.keys.insert(key_id, key);
        Ok(())
    }

    /// Add a new key and promote it to be the active encryption key.
    pub fn rotate(
        &mut self,
        new_key_id: impl Into<String>,
        new_key: KeyMaterial,
    ) -> Result<(), VaultError> {
        let new_key_id = new_key_id.into();
        validate_key_id(&new_key_id)?;
        if self.keys.contains_key(&new_key_id) {
            return Err(VaultError::DuplicateKeyId(new_key_id));
        }
        self.keys.insert(new_key_id.clone(), new_key);
        self.active_key_id = new_key_id;
        Ok(())
    }

    /// Return the currently active key identifier.
    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Return all registered key identifiers in sorted order.
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.keys().map(String::as_str).collect()
    }

    /// Encrypt arbitrary plaintext bytes with Additional Authenticated Data (AAD) tenant binding.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedEnvelope, VaultError> {
        let key = self
            .keys
            .get(&self.active_key_id)
            .ok_or_else(|| VaultError::KeyNotFound(self.active_key_id.clone()))?;

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;

        Ok(EncryptedEnvelope {
            version: ENVELOPE_VERSION,
            algorithm: ALGORITHM_XCHACHA20_POLY1305.to_string(),
            key_id: self.active_key_id.clone(),
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext_b64: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    /// Decrypt an `EncryptedEnvelope` verifying its Poly1305 tag and AAD tenant binding.
    pub fn decrypt(&self, envelope: &EncryptedEnvelope, aad: &[u8]) -> Result<Vec<u8>, VaultError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(VaultError::InvalidEnvelope(format!(
                "unsupported envelope version: {}",
                envelope.version
            )));
        }
        if envelope.algorithm != ALGORITHM_XCHACHA20_POLY1305 {
            return Err(VaultError::InvalidEnvelope(format!(
                "unsupported algorithm: {}",
                envelope.algorithm
            )));
        }

        let key = self
            .keys
            .get(&envelope.key_id)
            .ok_or_else(|| VaultError::KeyNotFound(envelope.key_id.clone()))?;

        let nonce_raw = URL_SAFE_NO_PAD
            .decode(&envelope.nonce_b64)
            .map_err(|e| VaultError::InvalidEnvelope(format!("invalid nonce base64: {e}")))?;
        if nonce_raw.len() != NONCE_LEN {
            return Err(VaultError::InvalidEnvelope(format!(
                "invalid nonce length: expected {NONCE_LEN}, got {}",
                nonce_raw.len()
            )));
        }

        let ciphertext = URL_SAFE_NO_PAD
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| VaultError::InvalidEnvelope(format!("invalid ciphertext base64: {e}")))?;

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let nonce = XNonce::from_slice(&nonce_raw);

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)
    }

    /// Convenience helper to encrypt a UTF-8 string with AAD tenant binding.
    pub fn encrypt_string(
        &self,
        plaintext: &str,
        aad: &[u8],
    ) -> Result<EncryptedEnvelope, VaultError> {
        self.encrypt(plaintext.as_bytes(), aad)
    }

    /// Convenience helper to decrypt an envelope into a UTF-8 string.
    pub fn decrypt_string(
        &self,
        envelope: &EncryptedEnvelope,
        aad: &[u8],
    ) -> Result<String, VaultError> {
        let mut raw = self.decrypt(envelope, aad)?;
        let result =
            String::from_utf8(raw.clone()).map_err(|e| VaultError::InvalidUtf8(e.to_string()));
        raw.zeroize();
        result
    }

    /// Re-encrypt an envelope produced by an older key using the current active key.
    pub fn re_encrypt(
        &self,
        envelope: &EncryptedEnvelope,
        aad: &[u8],
    ) -> Result<EncryptedEnvelope, VaultError> {
        let mut plaintext = self.decrypt(envelope, aad)?;
        let rotated = self.encrypt(&plaintext, aad);
        plaintext.zeroize();
        rotated
    }
}

fn validate_key_id(key_id: &str) -> Result<(), VaultError> {
    if key_id.is_empty() {
        return Err(VaultError::InvalidKeyId(
            "key_id must not be empty".to_string(),
        ));
    }
    if key_id.contains(':') || key_id.chars().any(char::is_whitespace) {
        return Err(VaultError::InvalidKeyId(
            "key_id must not contain ':' or whitespace".to_string(),
        ));
    }
    Ok(())
}
