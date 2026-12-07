use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::envelope::{KeyMaterial, KEY_LEN};
use crate::error::VaultError;

/// Minimum salt length in bytes for Argon2id derivation.
pub const MIN_SALT_LEN: usize = 8;

/// Tunable Argon2id key derivation parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 19456 KiB, OWASP minimum interactive baseline).
    pub memory_kib: u32,
    /// Time cost / iterations (default: 2).
    pub iterations: u32,
    /// Parallelism / lanes (default: 1).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// Derive a 256-bit `KeyMaterial` from a passphrase and salt using Argon2id (v0x13)
/// with default OWASP-aligned parameters (`19456 KiB`, `t=2`, `p=1`).
pub fn derive_key_from_passphrase(
    passphrase: &str,
    salt: &[u8],
) -> Result<KeyMaterial, VaultError> {
    derive_key_from_passphrase_with_params(passphrase, salt, KdfParams::default())
}

/// Derive a 256-bit `KeyMaterial` from a passphrase and salt using explicit Argon2id parameters.
pub fn derive_key_from_passphrase_with_params(
    passphrase: &str,
    salt: &[u8],
    kdf_params: KdfParams,
) -> Result<KeyMaterial, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::InvalidInput(
            "passphrase must not be empty".to_string(),
        ));
    }
    if salt.len() < MIN_SALT_LEN {
        return Err(VaultError::InvalidInput(format!(
            "salt must be at least {MIN_SALT_LEN} bytes, got {}",
            salt.len()
        )));
    }

    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::KeyDerivationFailed(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut derived)
        .map_err(|e| VaultError::KeyDerivationFailed(e.to_string()))?;

    let key = KeyMaterial::from_array(derived);
    derived.zeroize();
    Ok(key)
}
