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
        let k1 = derive_key_from_passphrase_with_params(
            "correct-horse-battery",
            b"salt-12345678",
            params,
        )
        .unwrap();
        let k2 = derive_key_from_passphrase_with_params(
            "correct-horse-battery",
            b"salt-12345678",
            params,
        )
        .unwrap();
        let k3 = derive_key_from_passphrase_with_params(
            "correct-horse-battery",
            b"salt-87654321",
            params,
        )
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
        assert_eq!(mask_pii("   ", PiiKind::Email), "");

        // Email edge cases
        assert_eq!(mask_pii("not-an-email", PiiKind::Email), "n**********l");
        assert_eq!(mask_pii("@example.com", PiiKind::Email), "@example.com");
        assert_eq!(mask_pii("a@example.com", PiiKind::Email), "*@example.com");
        assert_eq!(mask_pii("ab@example.com", PiiKind::Email), "a*@example.com");

        // Short phone, card, national ID, and generic strings
        assert_eq!(mask_pii("1234", PiiKind::Phone), "****");
        assert_eq!(mask_pii("1234", PiiKind::CardNumber), "****");
        assert_eq!(mask_pii("12", PiiKind::CardNumber), "****");
        assert_eq!(mask_pii("12345", PiiKind::NationalId), "*****");
        assert_eq!(mask_pii("ab", PiiKind::Generic), "**");
    }

    #[test]
    fn key_material_and_key_ring_edge_cases() {
        let generated = KeyMaterial::generate();
        assert_eq!(generated.as_bytes().len(), KEY_LEN);
        assert_eq!(format!("{generated:?}"), "KeyMaterial([REDACTED])");

        let from_slice = KeyMaterial::from_slice(&[0x55; KEY_LEN]).unwrap();
        assert_eq!(from_slice.as_bytes(), &[0x55; KEY_LEN]);
        assert_eq!(
            KeyMaterial::from_slice(&[0x55; 16]).unwrap_err(),
            VaultError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: 16
            }
        );

        assert!(matches!(
            KeyRing::new("", KeyMaterial::from_array([0x11; KEY_LEN])),
            Err(VaultError::InvalidKeyId(_))
        ));
        assert!(matches!(
            KeyRing::new("bad:id", KeyMaterial::from_array([0x11; KEY_LEN])),
            Err(VaultError::InvalidKeyId(_))
        ));
        assert!(matches!(
            KeyRing::new("bad id", KeyMaterial::from_array([0x11; KEY_LEN])),
            Err(VaultError::InvalidKeyId(_))
        ));

        let mut ring = KeyRing::new("k1", KeyMaterial::from_array([0x11; KEY_LEN])).unwrap();
        ring.add_key("k0", KeyMaterial::from_array([0x01; KEY_LEN]))
            .unwrap();
        assert_eq!(ring.key_ids(), vec!["k0", "k1"]);
        assert_eq!(
            ring.add_key("k1", KeyMaterial::from_array([0x22; KEY_LEN]))
                .unwrap_err(),
            VaultError::DuplicateKeyId("k1".to_string())
        );
        assert_eq!(
            ring.rotate("k1", KeyMaterial::from_array([0x22; KEY_LEN]))
                .unwrap_err(),
            VaultError::DuplicateKeyId("k1".to_string())
        );

        // Non-UTF-8 bytes fail decrypt_string cleanly
        let raw_env = ring.encrypt(&[0xff, 0xfe, 0xfd], b"aad").unwrap();
        assert!(matches!(
            ring.decrypt_string(&raw_env, b"aad"),
            Err(VaultError::InvalidUtf8(_))
        ));
    }

    #[test]
    fn envelope_parsing_and_decrypt_validation_errors() {
        let ring = KeyRing::new("k1", KeyMaterial::from_array([0x33; KEY_LEN])).unwrap();
        let valid = ring.encrypt_string("secret", b"aad").unwrap();

        // Compact token error branches
        assert!(EncryptedEnvelope::from_compact_token("bad").is_err());
        assert!(EncryptedEnvelope::from_compact_token("1:k1:aa:bb").is_err());
        assert!(EncryptedEnvelope::from_compact_token("vx:k1:aa:bb").is_err());
        assert!(EncryptedEnvelope::from_compact_token("v2:k1:aa:bb").is_err());
        assert!(EncryptedEnvelope::from_compact_token("v1::aa:bb").is_err());
        assert!(EncryptedEnvelope::from_compact_token("v1:k1::bb").is_err());
        assert!(EncryptedEnvelope::from_compact_token("v1:k1:aa:").is_err());

        // Decrypt validation branches
        let mut bad_ver = valid.clone();
        bad_ver.version = 2;
        assert!(matches!(
            ring.decrypt(&bad_ver, b"aad"),
            Err(VaultError::InvalidEnvelope(_))
        ));

        let mut bad_alg = valid.clone();
        bad_alg.algorithm = "AES-GCM".to_string();
        assert!(matches!(
            ring.decrypt(&bad_alg, b"aad"),
            Err(VaultError::InvalidEnvelope(_))
        ));

        let mut bad_key = valid.clone();
        bad_key.key_id = "missing-key".to_string();
        assert_eq!(
            ring.decrypt(&bad_key, b"aad").unwrap_err(),
            VaultError::KeyNotFound("missing-key".to_string())
        );

        let mut bad_nonce_b64 = valid.clone();
        bad_nonce_b64.nonce_b64 = "!!!not-base64!!!".to_string();
        assert!(matches!(
            ring.decrypt(&bad_nonce_b64, b"aad"),
            Err(VaultError::InvalidEnvelope(_))
        ));

        let mut short_nonce = valid.clone();
        short_nonce.nonce_b64 = "AAAA".to_string();
        assert!(matches!(
            ring.decrypt(&short_nonce, b"aad"),
            Err(VaultError::InvalidEnvelope(_))
        ));

        let mut bad_ct_b64 = valid;
        bad_ct_b64.ciphertext_b64 = "!!!not-base64!!!".to_string();
        assert!(matches!(
            ring.decrypt(&bad_ct_b64, b"aad"),
            Err(VaultError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn kdf_blind_index_and_receipt_edge_cases() {
        // KDF defaults and errors
        let derived = derive_key_from_passphrase("my-passphrase", b"12345678").unwrap();
        assert_eq!(derived.as_bytes().len(), KEY_LEN);
        assert!(matches!(
            derive_key_from_passphrase("", b"12345678"),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            derive_key_from_passphrase_with_params(
                "pass",
                b"12345678",
                KdfParams {
                    memory_kib: 0,
                    iterations: 0,
                    parallelism: 0,
                }
            ),
            Err(VaultError::KeyDerivationFailed(_))
        ));

        // Blind index error paths
        assert!(matches!(
            hmac_sha256_blind_index("user@example.com", b""),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            hmac_sha256_blind_index("   \t\n  ", b"pepper"),
            Err(VaultError::InvalidInput(_))
        ));

        // Receipt edge cases and all ConsentAction variants
        assert!(verify_receipt_chain(&[], None).unwrap());

        let base_input =
            |id: &str, action: ConsentAction, prev: Option<String>| ConsentReceiptInput {
                receipt_id: id.to_string(),
                tenant_id: "tenant-za".to_string(),
                subject_blind_index: "abc123".to_string(),
                purpose: "budget_vault".to_string(),
                legal_basis: "POPIA Sec 11(1)(a)".to_string(),
                action,
                timestamp_utc: "2026-12-07T23:55:00Z".to_string(),
                previous_hash: prev,
                metadata_canonical: None,
            };

        // Empty required field and empty signing key errors
        let mut empty_field = base_input("", ConsentAction::Grant, None);
        assert!(generate_consent_receipt(empty_field.clone(), None).is_err());
        empty_field.receipt_id = "r-1".to_string();
        assert!(generate_consent_receipt(empty_field, Some(b"")).is_err());

        // Unsigned receipt + all remaining action variants
        let u1 = generate_consent_receipt(base_input("r-upd", ConsentAction::Update, None), None)
            .unwrap();
        let u2 = generate_consent_receipt(
            base_input(
                "r-acc",
                ConsentAction::AccessRequest,
                Some(u1.sha256_hash.clone()),
            ),
            None,
        )
        .unwrap();
        let u3 = generate_consent_receipt(
            base_input(
                "r-era",
                ConsentAction::ErasureRequest,
                Some(u2.sha256_hash.clone()),
            ),
            None,
        )
        .unwrap();

        assert!(verify_consent_receipt(&u1, None).unwrap());
        assert!(!verify_consent_receipt(&u1, Some(b"key")).unwrap());
        assert!(verify_receipt_chain(&[u1.clone(), u2.clone(), u3.clone()], None).unwrap());

        // Broken chain link
        assert!(!verify_receipt_chain(&[u1.clone(), u3], None).unwrap());

        // Schema version mismatch and empty verify key
        let mut bad_schema = u1.clone();
        bad_schema.schema_version = 99;
        assert!(!verify_consent_receipt(&bad_schema, None).unwrap());

        let signed = generate_consent_receipt(
            base_input("r-sig", ConsentAction::Grant, None),
            Some(b"secret"),
        )
        .unwrap();
        assert!(verify_consent_receipt(&signed, Some(b"")).is_err());

        // Different length hash fails constant_time_eq
        let mut short_hash = signed;
        short_hash.sha256_hash = "deadbeef".to_string();
        assert!(!verify_consent_receipt(&short_hash, Some(b"secret")).unwrap());
    }
}
