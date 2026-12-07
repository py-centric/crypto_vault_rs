import pytest

from crypto_vault_rs import CryptoVault, CryptoVaultError


def test_version() -> None:
    vault = CryptoVault()
    assert vault.version() == "0.1.0"


def test_encrypt_decrypt_rotation_and_aad() -> None:
    vault = CryptoVault()
    k1 = bytes([0x11] * 32)
    k2 = bytes([0x22] * 32)

    envelope = vault.encrypt("k1", {"k1": k1}, "9001015009087", aad="tenant:za-01")
    assert envelope["key_id"] == "k1"
    assert envelope["algorithm"] == "XChaCha20-Poly1305"

    plaintext = vault.decrypt("k2", {"k1": k1, "k2": k2}, envelope, aad="tenant:za-01")
    assert plaintext == b"9001015009087"

    with pytest.raises(CryptoVaultError):
        vault.decrypt("k2", {"k1": k1, "k2": k2}, envelope, aad="tenant:wrong")


def test_argon2id_kdf() -> None:
    vault = CryptoVault()
    params = {"memory_kib": 1024, "iterations": 1, "parallelism": 1}
    d1 = vault.derive_key_from_passphrase("hunter2-strong", b"salt-12345678", params=params)
    d2 = vault.derive_key_from_passphrase("hunter2-strong", b"salt-12345678", params=params)
    assert len(d1) == 32
    assert d1 == d2


def test_blind_index() -> None:
    vault = CryptoVault()
    idx1 = vault.hmac_sha256_blind_index("  Alice@Example.COM ", b"pepper-v1")
    idx2 = vault.hmac_sha256_blind_index("alice@example.com", b"pepper-v1")
    assert len(idx1) == 64
    assert idx1 == idx2


def test_consent_receipt_and_tamper_detection() -> None:
    vault = CryptoVault()
    subject_idx = vault.hmac_sha256_blind_index("subject@za.org", b"pepper-v1")
    receipt = vault.generate_consent_receipt(
        {
            "receipt_id": "rcpt-py-01",
            "tenant_id": "tenant-za-01",
            "subject_blind_index": subject_idx,
            "purpose": "payroll_processing",
            "legal_basis": "POPIA Section 11(1)(b)",
            "action": "grant",
            "timestamp_utc": "2026-12-07T22:58:05Z",
        },
        signing_key=b"audit-secret",
    )
    assert vault.verify_consent_receipt(receipt, signing_key=b"audit-secret") is True

    tampered = dict(receipt)
    tampered["purpose"] = "unauthorised_marketing"
    assert vault.verify_consent_receipt(tampered, signing_key=b"audit-secret") is False


def test_mask_pii() -> None:
    vault = CryptoVault()
    assert vault.mask_pii("alice@example.com", "email") == "a***e@example.com"
    assert vault.mask_pii("4111 1111 1111 4242", "card_number") == "****-****-****-4242"
