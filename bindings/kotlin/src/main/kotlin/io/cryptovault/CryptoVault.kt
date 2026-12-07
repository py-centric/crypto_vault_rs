package io.cryptovault

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import org.json.JSONObject
import java.util.Base64

class CryptoVaultException(message: String) : RuntimeException(message)

interface CryptoVaultNative : Library {
    fun cv_version(): Pointer?
    fun cv_encrypt_json(requestJson: String): Pointer?
    fun cv_decrypt_json(requestJson: String): Pointer?
    fun cv_derive_key_json(requestJson: String): Pointer?
    fun cv_blind_index_json(requestJson: String): Pointer?
    fun cv_generate_receipt_json(requestJson: String): Pointer?
    fun cv_verify_receipt_json(requestJson: String): Pointer?
    fun cv_mask_pii_json(requestJson: String): Pointer?
    fun cv_free_string(ptr: Pointer?)
}

/**
 * Pure FOSS Kotlin JNA wrapper over libcrypto_vault_ffi.
 */
class CryptoVault(
    private val nativeLib: CryptoVaultNative = Native.load(
        System.getenv("CRYPTO_VAULT_LIB_PATH") ?: "crypto_vault_ffi",
        CryptoVaultNative::class.java
    )
) {
    private fun consumePtr(ptr: Pointer?): JSONObject {
        if (ptr == null) {
            throw CryptoVaultException("crypto_vault_ffi returned a null pointer")
        }
        return try {
            val raw = ptr.getString(0, "UTF-8")
            val parsed = JSONObject(raw)
            if (!parsed.optBoolean("ok", false)) {
                throw CryptoVaultException(
                    parsed.optString("error", "unknown crypto_vault_ffi error")
                )
            }
            parsed.getJSONObject("data")
        } finally {
            nativeLib.cv_free_string(ptr)
        }
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun version(): String = consumePtr(nativeLib.cv_version()).getString("version")

    fun encrypt(
        activeKeyId: String,
        keys: Map<String, ByteArray>,
        plaintext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): JSONObject {
        val keysObj = JSONObject()
        for ((kid, rawKey) in keys) {
            keysObj.put(kid, b64(rawKey))
        }
        val req = JSONObject()
            .put("active_key_id", activeKeyId)
            .put("keys", keysObj)
            .put("plaintext_b64", b64(plaintext))
            .put("aad_b64", b64(aad))
        return consumePtr(nativeLib.cv_encrypt_json(req.toString()))
    }

    fun decrypt(
        activeKeyId: String,
        keys: Map<String, ByteArray>,
        envelope: JSONObject,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        val keysObj = JSONObject()
        for ((kid, rawKey) in keys) {
            keysObj.put(kid, b64(rawKey))
        }
        val req = JSONObject()
            .put("active_key_id", activeKeyId)
            .put("keys", keysObj)
            .put("envelope", envelope)
            .put("aad_b64", b64(aad))
        val data = consumePtr(nativeLib.cv_decrypt_json(req.toString()))
        return Base64.getDecoder().decode(data.getString("plaintext_b64"))
    }

    fun deriveKeyFromPassphrase(
        passphrase: String,
        salt: ByteArray,
        memoryKib: Int? = null,
        iterations: Int? = null,
        parallelism: Int? = null
    ): ByteArray {
        val req = JSONObject()
            .put("passphrase", passphrase)
            .put("salt_b64", b64(salt))
        if (memoryKib != null && iterations != null && parallelism != null) {
            req.put(
                "params",
                JSONObject()
                    .put("memory_kib", memoryKib)
                    .put("iterations", iterations)
                    .put("parallelism", parallelism)
            )
        }
        val data = consumePtr(nativeLib.cv_derive_key_json(req.toString()))
        return Base64.getDecoder().decode(data.getString("key_b64"))
    }

    fun hmacSha256BlindIndex(value: String, pepper: ByteArray): String {
        val req = JSONObject()
            .put("value", value)
            .put("pepper_b64", b64(pepper))
        return consumePtr(nativeLib.cv_blind_index_json(req.toString())).getString("index_hex")
    }

    fun generateConsentReceipt(
        input: JSONObject,
        signingKey: ByteArray? = null
    ): JSONObject {
        val req = JSONObject()
            .put("input", input)
            .put("signing_key_b64", signingKey?.let { b64(it) } ?: JSONObject.NULL)
        return consumePtr(nativeLib.cv_generate_receipt_json(req.toString()))
    }

    fun verifyConsentReceipt(
        receipt: JSONObject,
        signingKey: ByteArray? = null
    ): Boolean {
        val req = JSONObject()
            .put("receipt", receipt)
            .put("signing_key_b64", signingKey?.let { b64(it) } ?: JSONObject.NULL)
        return consumePtr(nativeLib.cv_verify_receipt_json(req.toString())).getBoolean("valid")
    }

    fun maskPii(value: String, kind: String = "generic"): String {
        val req = JSONObject()
            .put("value", value)
            .put("kind", kind)
        return consumePtr(nativeLib.cv_mask_pii_json(req.toString())).getString("masked")
    }
}
