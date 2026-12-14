use base64::Engine;

use crypto_vault_core::{
    blind_index::hmac_sha256_blind_index,
    envelope::{KeyMaterial, KeyRing, KEY_LEN},
    kdf::{derive_key_from_passphrase_with_params, KdfParams},
    mask::{mask_pii, PiiKind},
    receipt::{
        generate_consent_receipt, verify_consent_receipt, verify_receipt_chain, ConsentAction,
        ConsentReceiptInput,
    },
    VaultError,
};

/// AC1: Envelope encrypt/decrypt round-trip with multi-key rotation ([INV-PII-FERNET])
/// preserving plaintext across key versions.
#[test]
fn ac1_envelope_round_trip_multi_key_rotation_preserves_plaintext() {
    let key_v1 = KeyMaterial::from_array([0x11; KEY_LEN]);
    let key_v2 = KeyMaterial::from_array([0x22; KEY_LEN]);
    let mut ring = KeyRing::new("key-v1", key_v1).unwrap();

    let pii = "9001015009087";
    let aad = b"tenant:za-clinic-001";

    let env_v1 = ring.encrypt_string(pii, aad).unwrap();
    assert_eq!(env_v1.key_id, "key-v1");

    // Rotate to key-v2; the old envelope must still decrypt to the same plaintext.
    ring.rotate("key-v2", key_v2).unwrap();
    assert_eq!(ring.active_key_id(), "key-v2");
    assert_eq!(ring.decrypt_string(&env_v1, aad).unwrap(), pii);

    // Re-encrypt onto the active key-v2; plaintext must be preserved.
    let env_v2 = ring.re_encrypt(&env_v1, aad).unwrap();
    assert_eq!(env_v2.key_id, "key-v2");
    assert_eq!(ring.decrypt_string(&env_v2, aad).unwrap(), pii);

    // Plaintext is identical across key versions.
    assert_eq!(
        ring.decrypt_string(&env_v1, aad).unwrap(),
        ring.decrypt_string(&env_v2, aad).unwrap()
    );
}

/// AC2: Tampered ciphertext and wrong-key decryption strictly rejected (fail-closed auth).
#[test]
fn ac2_tampered_ciphertext_and_wrong_key_decryption_rejected() {
    let key_a = KeyMaterial::from_array([0xaa; KEY_LEN]);
    let key_b = KeyMaterial::from_array([0xbb; KEY_LEN]);
    let key_a_wrong = KeyMaterial::from_array([0xcc; KEY_LEN]);
    let ring_a = KeyRing::new("key-a", key_a).unwrap();
    let mut ring_b = KeyRing::new("key-b", key_b).unwrap();
    // Same key id, wrong key material: tests wrong-key authentication failure.
    ring_b.add_key("key-a", key_a_wrong).unwrap();

    let aad = b"tenant:za-clinic-002";
    let env = ring_a.encrypt_string("sensitive-pii", aad).unwrap();

    // Tamper with a single ciphertext byte.
    let mut tampered = env.clone();
    let mut bytes = base64_decode(&tampered.ciphertext_b64).unwrap();
    bytes[0] ^= 0x01;
    tampered.ciphertext_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    assert_eq!(
        ring_a.decrypt_string(&tampered, aad).unwrap_err(),
        VaultError::DecryptionFailed
    );

    // Wrong key material for the same key id must fail fail-closed.
    assert_eq!(
        ring_b.decrypt_string(&env, aad).unwrap_err(),
        VaultError::DecryptionFailed
    );

    // Wrong AAD (tenant binding) must fail fail-closed.
    assert_eq!(
        ring_a.decrypt_string(&env, b"tenant:other").unwrap_err(),
        VaultError::DecryptionFailed
    );

    // Tampered nonce must fail fail-closed.
    let mut bad_nonce = env.clone();
    bad_nonce.nonce_b64 = "AAAA".to_string();
    assert!(matches!(
        ring_a.decrypt(&bad_nonce, aad).unwrap_err(),
        VaultError::InvalidEnvelope(_)
    ));
}

/// AC3: Deterministic HMAC blind index for SA ID numbers & emails
/// (equal inputs match, different keys/salts diverge, zero plaintext leak).
#[test]
fn ac3_deterministic_blind_index_sa_id_and_email() {
    let pepper = b"popia-blind-index-pepper-v1";

    // SA ID: equal inputs match (normalization collapses irregular whitespace runs).
    let sa_id_1 = "900101  5009   087";
    let sa_id_2 = "900101 5009 087";
    let idx_sa_1 = hmac_sha256_blind_index(sa_id_1, pepper).unwrap();
    let idx_sa_2 = hmac_sha256_blind_index(sa_id_2, pepper).unwrap();
    assert_eq!(idx_sa_1, idx_sa_2);
    assert_eq!(idx_sa_1.len(), 64);

    // Email: normalized equivalents match.
    let email_raw = "  Alice.Smith@Example.COM ";
    let email_norm = "alice.smith@example.com";
    let idx_email_1 = hmac_sha256_blind_index(email_raw, pepper).unwrap();
    let idx_email_2 = hmac_sha256_blind_index(email_norm, pepper).unwrap();
    assert_eq!(idx_email_1, idx_email_2);

    // Different inputs diverge.
    let idx_other = hmac_sha256_blind_index("bob@example.com", pepper).unwrap();
    assert_ne!(idx_email_1, idx_other);

    // Different pepper diverges (key/salt sensitivity).
    let idx_different_pepper = hmac_sha256_blind_index(email_norm, b"other-pepper").unwrap();
    assert_ne!(idx_email_2, idx_different_pepper);

    // Zero plaintext leak: the index must not contain any readable plaintext fragment.
    assert!(!idx_email_1.contains("alice"));
    assert!(!idx_email_1.contains("example"));
    assert!(!idx_sa_1.contains("9001015009087"));

    // Empty / whitespace-only value after normalization is rejected fail-closed.
    assert!(matches!(
        hmac_sha256_blind_index("   \t\n  ", pepper).unwrap_err(),
        VaultError::InvalidInput(_)
    ));
}

/// AC4: PII masking & cryptographic audit receipt verification.
#[test]
fn ac4_pii_masking_and_audit_receipt_verification() {
    // PII masking for safe logging/UI/audit export.
    assert_eq!(
        mask_pii("alice@example.com", PiiKind::Email),
        "a***e@example.com"
    );
    assert_eq!(mask_pii("+27821234567", PiiKind::Phone), "********4567");
    assert_eq!(
        mask_pii("9001015009087", PiiKind::NationalId),
        "90********087"
    );
    assert_eq!(
        mask_pii("4111 1111 1111 4242", PiiKind::CardNumber),
        "****-****-****-4242"
    );
    assert_eq!(mask_pii("Thabo", PiiKind::Generic), "T***o");
    assert_eq!(mask_pii("", PiiKind::Generic), "");

    // Audit receipt generation and verification.
    let signing_key = b"audit-hmac-secret-2026";
    let subject_idx = hmac_sha256_blind_index("subject@example.co.za", b"pepper").unwrap();

    let r1 = generate_consent_receipt(
        ConsentReceiptInput {
            receipt_id: "rcpt-001".to_string(),
            tenant_id: "tenant-za-01".to_string(),
            subject_blind_index: subject_idx.clone(),
            purpose: "clinical_records_processing".to_string(),
            legal_basis: "POPIA Section 11(1)(a) / GDPR Art 6(1)(a)".to_string(),
            action: ConsentAction::Grant,
            timestamp_utc: "2026-12-07T22:58:05Z".to_string(),
            previous_hash: None,
            metadata_canonical: Some("{\"channel\":\"web\"}".to_string()),
        },
        Some(signing_key),
    )
    .unwrap();

    assert!(verify_consent_receipt(&r1, Some(signing_key)).unwrap());
    assert!(!verify_consent_receipt(&r1, Some(b"wrong-key")).unwrap());

    let r2 = generate_consent_receipt(
        ConsentReceiptInput {
            receipt_id: "rcpt-002".to_string(),
            tenant_id: "tenant-za-01".to_string(),
            subject_blind_index: subject_idx,
            purpose: "clinical_records_processing".to_string(),
            legal_basis: "POPIA Section 11(2)(b) / GDPR Art 7(3)".to_string(),
            action: ConsentAction::Withdraw,
            timestamp_utc: "2026-12-07T23:10:00Z".to_string(),
            previous_hash: Some(r1.sha256_hash.clone()),
            metadata_canonical: None,
        },
        Some(signing_key),
    )
    .unwrap();

    assert!(verify_receipt_chain(&[r1.clone(), r2.clone()], Some(signing_key)).unwrap());

    // Tampered purpose fails verification (fail-closed).
    let mut tampered = r2.clone();
    tampered.purpose = "marketing".to_string();
    assert!(!verify_consent_receipt(&tampered, Some(signing_key)).unwrap());
    assert!(!verify_receipt_chain(&[r1, tampered], Some(signing_key)).unwrap());
}

/// AC5: Empty/Unicode PII payloads and invalid key length fail-closed error handling.
#[test]
fn ac5_empty_unicode_pii_and_invalid_key_length_fail_closed() {
    let key = KeyMaterial::from_array([0x33; KEY_LEN]);
    let ring = KeyRing::new("k1", key).unwrap();
    let aad = b"tenant:za-clinic-003";

    // Empty plaintext round-trips.
    let empty_env = ring.encrypt_string("", aad).unwrap();
    assert_eq!(ring.decrypt_string(&empty_env, aad).unwrap(), "");

    // Unicode PII round-trips losslessly.
    let unicode_pii = "Nomvula \u{1F600} M\u{00E9}ller <n\u{00F8}rmaliz@example.co.za>";
    let unicode_env = ring.encrypt_string(unicode_pii, aad).unwrap();
    assert_eq!(ring.decrypt_string(&unicode_env, aad).unwrap(), unicode_pii);

    // Invalid key length (non-32 bytes) fails fail-closed.
    assert_eq!(
        KeyMaterial::from_slice(&[0x55; 16]).unwrap_err(),
        VaultError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: 16
        }
    );
    assert_eq!(
        KeyMaterial::from_slice(&[0x55; 64]).unwrap_err(),
        VaultError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: 64
        }
    );

    // Non-UTF-8 plaintext fails decrypt_string cleanly.
    let raw_env = ring.encrypt(&[0xff, 0xfe, 0xfd], aad).unwrap();
    assert!(matches!(
        ring.decrypt_string(&raw_env, aad).unwrap_err(),
        VaultError::InvalidUtf8(_)
    ));

    // Blind index with empty pepper fails fail-closed.
    assert!(matches!(
        hmac_sha256_blind_index("user@example.com", b"").unwrap_err(),
        VaultError::InvalidInput(_)
    ));

    // Argon2id with short salt fails fail-closed.
    let params = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    assert!(matches!(
        derive_key_from_passphrase_with_params("pass", b"short", params).unwrap_err(),
        VaultError::InvalidInput(_)
    ));
}

/// Decode URL-safe base64 (no padding) into raw bytes.
fn base64_decode(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input)
}
