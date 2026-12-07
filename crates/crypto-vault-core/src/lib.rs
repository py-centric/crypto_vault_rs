#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Pure-Rust POPIA/GDPR cryptography, multi-key authenticated envelope encryption,
//! Argon2id key derivation, deterministic HMAC-SHA256 blind indexing, tamper-evident
//! SHA-256 consent receipts, and PII masking.

pub mod blind_index;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod mask;
pub mod receipt;

pub use blind_index::{hmac_sha256_blind_index, normalize_for_blind_index};
pub use envelope::{
    EncryptedEnvelope, KeyMaterial, KeyRing, ALGORITHM_XCHACHA20_POLY1305, ENVELOPE_VERSION,
    KEY_LEN, NONCE_LEN,
};
pub use error::VaultError;
pub use kdf::{
    derive_key_from_passphrase, derive_key_from_passphrase_with_params, KdfParams, MIN_SALT_LEN,
};
pub use mask::{mask_pii, PiiKind};
pub use receipt::{
    generate_consent_receipt, verify_consent_receipt, verify_receipt_chain, ConsentAction,
    ConsentReceipt, ConsentReceiptInput, RECEIPT_SCHEMA_VERSION,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encrypt_decrypt_and_key_rotation() {
        let k1 = KeyMaterial::from_array([0x11; KEY_LEN]);
        let k2 = KeyMaterial::from_array([0x22; KEY_LEN]);
        let mut ring = KeyRing::new("key-v1", k1).unwrap();

        let aad = b"tenant:za-clinic-001";
        let env_v1 = ring.encrypt_string("9001015009087", aad).unwrap();
        assert_eq!(env_v1.key_id, "key-v1");
        assert_eq!(env_v1.version, ENVELOPE_VERSION);
        assert_eq!(env_v1.algorithm, ALGORITHM_XCHACHA20_POLY1305);

        let token = env_v1.to_compact_token();
        let parsed = EncryptedEnvelope::from_compact_token(&token).unwrap();
        assert_eq!(parsed, env_v1);

        // Rotate to key-v2; old envelope must still decrypt
        ring.rotate("key-v2", k2).unwrap();
        assert_eq!(ring.active_key_id(), "key-v2");
        assert_eq!(ring.decrypt_string(&env_v1, aad).unwrap(), "9001015009087");

        // Wrong tenant AAD must fail authentication
        let err = ring.decrypt_string(&env_v1, b"tenant:other").unwrap_err();
        assert_eq!(err, VaultError::DecryptionFailed);

        // Re-encrypt onto active key-v2
        let env_v2 = ring.re_encrypt(&env_v1, aad).unwrap();
        assert_eq!(env_v2.key_id, "key-v2");
        assert_eq!(ring.decrypt_string(&env_v2, aad).unwrap(), "9001015009087");
    }

    #[test]
    fn argon2id_key_derivation_is_deterministic_and_salt_sensitive() {
        let params = KdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let k1 = derive_key_from_passphrase_with_params("correct-horse-battery", b"salt-12345678", params)
            .unwrap();
        let k2 = derive_key_from_passphrase_with_params("correct-horse-battery", b"salt-12345678", params)
            .unwrap();
        let k3 = derive_key_from_passphrase_with_params("correct-horse-battery", b"salt-87654321", params)
            .unwrap();

        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_ne!(k1.as_bytes(), k3.as_bytes());

        // Short salt rejected
        let err = derive_key_from_passphrase("pass", b"short").unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)));
    }

    #[test]
    fn blind_index_normalizes_and_is_deterministic() {
        let pepper = b"popia-blind-index-pepper-v1";
        let idx1 = hmac_sha256_blind_index("  Alice.Smith@Example.COM ", pepper).unwrap();
        let idx2 = hmac_sha256_blind_index("alice.smith@example.com", pepper).unwrap();
        let idx3 = hmac_sha256_blind_index("bob@example.com", pepper).unwrap();

        assert_eq!(idx1.len(), 64);
        assert_eq!(idx1, idx2);
        assert_ne!(idx1, idx3);

        // Internal whitespace collapsed
        let name1 = hmac_sha256_blind_index("Thabo   Mbeki", pepper).unwrap();
        let name2 = hmac_sha256_blind_index("thabo mbeki", pepper).unwrap();
        assert_eq!(name1, name2);
    }

    #[test]
    fn consent_receipt_generation_verification_and_chaining() {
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

        // Tamper with purpose
        let mut tampered = r2.clone();
        tampered.purpose = "marketing".to_string();
        assert!(!verify_consent_receipt(&tampered, Some(signing_key)).unwrap());
        assert!(!verify_receipt_chain(&[r1, tampered], Some(signing_key)).unwrap());
    }

    #[test]
    fn pii_masking_covers_all_kinds() {
        assert_eq!(mask_pii("alice@example.com", PiiKind::Email), "a***e@example.com");
        assert_eq!(mask_pii("+27821234567", PiiKind::Phone), "********4567");
        assert_eq!(mask_pii("9001015009087", PiiKind::NationalId), "90********087");
        assert_eq!(
            mask_pii("4111 1111 1111 4242", PiiKind::CardNumber),
            "****-****-****-4242"
        );
        assert_eq!(mask_pii("Thabo", PiiKind::Generic), "T***o");
        assert_eq!(mask_pii("", PiiKind::Generic), "");
    }
}
