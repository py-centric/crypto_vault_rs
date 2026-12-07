#ifndef CRYPTO_VAULT_FFI_H
#define CRYPTO_VAULT_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Return the library version as a heap-allocated JSON response string:
 * {"ok":true,"data":{"version":"0.1.0"}}
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_version(void);

/**
 * Encrypt plaintext with a multi-key XChaCha20-Poly1305 key ring and AAD.
 * Request JSON:
 * {
 *   "active_key_id": "k1",
 *   "keys": { "k1": "<base64_32_bytes>" },
 *   "plaintext_b64": "<base64>",
 *   "aad_b64": "<base64>"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_encrypt_json(const char *request_json);

/**
 * Decrypt an EncryptedEnvelope using the provided key ring and AAD.
 * Request JSON:
 * {
 *   "active_key_id": "k1",
 *   "keys": { "k1": "<base64_32_bytes>" },
 *   "envelope": { ... },
 *   "aad_b64": "<base64>"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_decrypt_json(const char *request_json);

/**
 * Derive a 32-byte key from a passphrase and salt via Argon2id.
 * Request JSON:
 * {
 *   "passphrase": "...",
 *   "salt_b64": "<base64>",
 *   "params": { "memory_kib": 19456, "iterations": 2, "parallelism": 1 }
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_derive_key_json(const char *request_json);

/**
 * Compute a deterministic normalized HMAC-SHA256 blind index (64-char hex).
 * Request JSON:
 * {
 *   "value": "Alice@Example.com",
 *   "pepper_b64": "<base64>"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_blind_index_json(const char *request_json);

/**
 * Generate a tamper-evident SHA-256 consent/audit receipt.
 * Request JSON:
 * {
 *   "input": { ...ConsentReceiptInput... },
 *   "signing_key_b64": "<optional base64>"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_generate_receipt_json(const char *request_json);

/**
 * Verify a tamper-evident SHA-256 consent/audit receipt.
 * Request JSON:
 * {
 *   "receipt": { ...ConsentReceipt... },
 *   "signing_key_b64": "<optional base64>"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_verify_receipt_json(const char *request_json);

/**
 * Mask a PII string according to kind ("email", "phone", "national_id", "card_number", "generic").
 * Request JSON:
 * {
 *   "value": "alice@example.com",
 *   "kind": "email"
 * }
 * Caller must release the returned pointer with cv_free_string().
 */
char *cv_mask_pii_json(const char *request_json);

/**
 * Free a heap-allocated C string previously returned by any cv_* function.
 * Passing NULL is a safe no-op.
 */
void cv_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_VAULT_FFI_H */
