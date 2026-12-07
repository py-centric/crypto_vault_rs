"""Pure FOSS Python bindings for crypto_vault_rs."""

from .ffi import CryptoVault, CryptoVaultError

__all__ = ["CryptoVault", "CryptoVaultError"]
