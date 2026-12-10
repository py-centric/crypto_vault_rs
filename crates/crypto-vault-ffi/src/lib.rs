#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr, CString};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use crypto_vault_core::{
    derive_key_from_passphrase, derive_key_from_passphrase_with_params, generate_consent_receipt,
    hmac_sha256_blind_index, mask_pii, verify_consent_receipt, ConsentReceipt, ConsentReceiptInput,
    EncryptedEnvelope, KdfParams, KeyMaterial, KeyRing, PiiKind, VaultError,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Serialize)]
struct FfiResponse<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct VersionData<'a> {
    version: &'a str,
}

#[derive(Deserialize)]
struct EncryptRequest {
    active_key_id: String,
    keys: BTreeMap<String, String>,
    plaintext_b64: String,
    #[serde(default)]
    aad_b64: String,
}

#[derive(Deserialize)]
struct DecryptRequest {
    active_key_id: String,
    keys: BTreeMap<String, String>,
    envelope: EncryptedEnvelope,
    #[serde(default)]
    aad_b64: String,
}

#[derive(Serialize)]
struct DecryptData {
    plaintext_b64: String,
}

#[derive(Deserialize)]
struct DeriveKeyRequest {
    passphrase: String,
    salt_b64: String,
    params: Option<KdfParams>,
}

#[derive(Serialize)]
struct DeriveKeyData {
    key_b64: String,
}

#[derive(Deserialize)]
struct BlindIndexRequest {
    value: String,
    pepper_b64: String,
}

#[derive(Serialize)]
struct BlindIndexData {
    index_hex: String,
}

#[derive(Deserialize)]
struct GenerateReceiptRequest {
    input: ConsentReceiptInput,
    signing_key_b64: Option<String>,
}

#[derive(Deserialize)]
struct VerifyReceiptRequest {
    receipt: ConsentReceipt,
    signing_key_b64: Option<String>,
}

#[derive(Serialize)]
struct VerifyReceiptData {
    valid: bool,
}

#[derive(Deserialize)]
struct MaskPiiRequest {
    value: String,
    kind: PiiKind,
}

#[derive(Serialize)]
struct MaskPiiData {
    masked: String,
}

fn to_c_string(json: String) -> *mut c_char {
    match CString::new(json) {
        Ok(c) => c.into_raw(),
        Err(_) => {
            let fallback = CString::new(r#"{"ok":false,"error":"interior nul byte in response"}"#);
            match fallback {
                Ok(c) => c.into_raw(),
                Err(_) => std::ptr::null_mut(),
            }
        }
    }
}

fn ok_json<T: Serialize>(data: T) -> *mut c_char {
    let resp = FfiResponse {
        ok: true,
        data: Some(data),
        error: None,
    };
    match serde_json::to_string(&resp) {
        Ok(s) => to_c_string(s),
        Err(e) => err_json(format!("serialization error: {e}")),
    }
}

fn err_json(message: impl Into<String>) -> *mut c_char {
    let resp: FfiResponse<()> = FfiResponse {
        ok: false,
        data: None,
        error: Some(message.into()),
    };
    let s = serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failure"}"#.to_string());
    to_c_string(s)
}

fn parse_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null request pointer".to_string());
    }
    // SAFETY: Caller passes a valid NUL-terminated C string; null was checked above.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(str::to_owned)
        .map_err(|e| format!("invalid UTF-8 in request: {e}"))
}

fn build_key_ring(
    active_key_id: &str,
    keys: &BTreeMap<String, String>,
) -> Result<KeyRing, String> {
    let active_b64 = keys
        .get(active_key_id)
        .ok_or_else(|| format!("active_key_id '{active_key_id}' missing from keys map"))?;
    let mut active_raw = STANDARD
        .decode(active_b64)
        .map_err(|e| format!("invalid base64 for active key: {e}"))?;
    let active_mat = KeyMaterial::from_slice(&active_raw).map_err(|e| e.to_string())?;
    active_raw.zeroize();

    let mut ring = KeyRing::new(active_key_id, active_mat).map_err(|e| e.to_string())?;
    for (kid, b64) in keys {
        if kid == active_key_id {
            continue;
        }
        let mut raw = STANDARD
            .decode(b64)
            .map_err(|e| format!("invalid base64 for key '{kid}': {e}"))?;
        let mat = KeyMaterial::from_slice(&raw).map_err(|e| e.to_string())?;
        raw.zeroize();
        ring.add_key(kid, mat).map_err(|e| e.to_string())?;
    }
    Ok(ring)
}

fn decode_optional_b64(val: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    match val {
        Some(s) => STANDARD
            .decode(s)
            .map(Some)
            .map_err(|e| format!("invalid base64: {e}")),
        None => Ok(None),
    }
}

fn map_vault_err(err: VaultError) -> String {
    err.to_string()
}

/// Return the crate version wrapped in the standard FFI JSON response envelope.
#[no_mangle]
pub extern "C" fn cv_version() -> *mut c_char {
    ok_json(VersionData {
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// Encrypt plaintext bytes using the supplied multi-key ring and AAD.
#[no_mangle]
pub extern "C" fn cv_encrypt_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<EncryptedEnvelope, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: EncryptRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let ring = build_key_ring(&req.active_key_id, &req.keys)?;
        let mut plaintext = STANDARD
            .decode(&req.plaintext_b64)
            .map_err(|e| format!("invalid plaintext_b64: {e}"))?;
        let aad = STANDARD
            .decode(&req.aad_b64)
            .map_err(|e| format!("invalid aad_b64: {e}"))?;
        let env = ring.encrypt(&plaintext, &aad).map_err(map_vault_err);
        plaintext.zeroize();
        env
    })();

    match result {
        Ok(env) => ok_json(env),
        Err(e) => err_json(e),
    }
}

/// Decrypt an `EncryptedEnvelope` using the supplied multi-key ring and AAD.
#[no_mangle]
pub extern "C" fn cv_decrypt_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<DecryptData, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: DecryptRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let ring = build_key_ring(&req.active_key_id, &req.keys)?;
        let aad = STANDARD
            .decode(&req.aad_b64)
            .map_err(|e| format!("invalid aad_b64: {e}"))?;
        let mut plaintext = ring.decrypt(&req.envelope, &aad).map_err(map_vault_err)?;
        let plaintext_b64 = STANDARD.encode(&plaintext);
        plaintext.zeroize();
        Ok(DecryptData { plaintext_b64 })
    })();

    match result {
        Ok(data) => ok_json(data),
        Err(e) => err_json(e),
    }
}

/// Derive a 32-byte key from a passphrase and salt via Argon2id.
#[no_mangle]
pub extern "C" fn cv_derive_key_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<DeriveKeyData, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: DeriveKeyRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let salt = STANDARD
            .decode(&req.salt_b64)
            .map_err(|e| format!("invalid salt_b64: {e}"))?;
        let key = match req.params {
            Some(p) => derive_key_from_passphrase_with_params(&req.passphrase, &salt, p),
            None => derive_key_from_passphrase(&req.passphrase, &salt),
        }
        .map_err(map_vault_err)?;
        Ok(DeriveKeyData {
            key_b64: STANDARD.encode(key.as_bytes()),
        })
    })();

    match result {
        Ok(data) => ok_json(data),
        Err(e) => err_json(e),
    }
}

/// Compute a deterministic normalized HMAC-SHA256 blind index.
#[no_mangle]
pub extern "C" fn cv_blind_index_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<BlindIndexData, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: BlindIndexRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let mut pepper = STANDARD
            .decode(&req.pepper_b64)
            .map_err(|e| format!("invalid pepper_b64: {e}"))?;
        let index_hex = hmac_sha256_blind_index(&req.value, &pepper).map_err(map_vault_err);
        pepper.zeroize();
        Ok(BlindIndexData {
            index_hex: index_hex?,
        })
    })();

    match result {
        Ok(data) => ok_json(data),
        Err(e) => err_json(e),
    }
}

/// Generate a tamper-evident SHA-256 consent/audit receipt.
#[no_mangle]
pub extern "C" fn cv_generate_receipt_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<ConsentReceipt, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: GenerateReceiptRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let mut signing_key = decode_optional_b64(req.signing_key_b64.as_deref())?;
        let receipt = generate_consent_receipt(req.input, signing_key.as_deref())
            .map_err(map_vault_err);
        if let Some(ref mut k) = signing_key {
            k.zeroize();
        }
        receipt
    })();

    match result {
        Ok(receipt) => ok_json(receipt),
        Err(e) => err_json(e),
    }
}

/// Verify a tamper-evident SHA-256 consent/audit receipt.
#[no_mangle]
pub extern "C" fn cv_verify_receipt_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<VerifyReceiptData, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: VerifyReceiptRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        let mut signing_key = decode_optional_b64(req.signing_key_b64.as_deref())?;
        let valid = verify_consent_receipt(&req.receipt, signing_key.as_deref())
            .map_err(map_vault_err);
        if let Some(ref mut k) = signing_key {
            k.zeroize();
        }
        Ok(VerifyReceiptData { valid: valid? })
    })();

    match result {
        Ok(data) => ok_json(data),
        Err(e) => err_json(e),
    }
}

/// Mask a PII value according to `PiiKind`.
#[no_mangle]
pub extern "C" fn cv_mask_pii_json(request_json: *const c_char) -> *mut c_char {
    let result = (|| -> Result<MaskPiiData, String> {
        let raw_json = parse_c_str(request_json)?;
        let req: MaskPiiRequest =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
        Ok(MaskPiiData {
            masked: mask_pii(&req.value, req.kind),
        })
    })();

    match result {
        Ok(data) => ok_json(data),
        Err(e) => err_json(e),
    }
}

/// Release a C string returned by any `cv_*` FFI function.
///
/// # Safety
/// `ptr` must either be null or a pointer previously returned by a `cv_*` function
/// in this library that has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn cv_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller upholds that `ptr` was allocated by `CString::into_raw` and is freed once.
    unsafe {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn call_and_parse(ptr: *mut c_char) -> Value {
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        unsafe {
            cv_free_string(ptr);
        }
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn ffi_roundtrip_all_operations() {
        let ver = call_and_parse(cv_version());
        assert_eq!(ver["ok"], true);
        assert_eq!(ver["data"]["version"], "1.0.0");

        let key_b64 = STANDARD.encode([0x42u8; 32]);
        let enc_req = CString::new(
            serde_json::json!({
                "active_key_id": "k1",
                "keys": { "k1": key_b64 },
                "plaintext_b64": STANDARD.encode("secret-pii"),
                "aad_b64": STANDARD.encode("tenant-1")
            })
            .to_string(),
        )
        .unwrap();
        let enc_resp = call_and_parse(cv_encrypt_json(enc_req.as_ptr()));
        assert_eq!(enc_resp["ok"], true);

        let dec_req = CString::new(
            serde_json::json!({
                "active_key_id": "k1",
                "keys": { "k1": key_b64 },
                "envelope": enc_resp["data"],
                "aad_b64": STANDARD.encode("tenant-1")
            })
            .to_string(),
        )
        .unwrap();
        let dec_resp = call_and_parse(cv_decrypt_json(dec_req.as_ptr()));
        assert_eq!(dec_resp["ok"], true);
        assert_eq!(
            dec_resp["data"]["plaintext_b64"],
            STANDARD.encode("secret-pii")
        );

        let mask_req = CString::new(
            serde_json::json!({ "value": "alice@example.com", "kind": "email" }).to_string(),
        )
        .unwrap();
        let mask_resp = call_and_parse(cv_mask_pii_json(mask_req.as_ptr()));
        assert_eq!(mask_resp["data"]["masked"], "a***e@example.com");
    }
}
