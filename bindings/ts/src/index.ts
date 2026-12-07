import { CString, FFIType, dlopen, type Pointer } from "bun:ffi";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export type PiiKind = "email" | "phone" | "national_id" | "card_number" | "generic";

export type ConsentAction =
  | "grant"
  | "withdraw"
  | "update"
  | "access_request"
  | "erasure_request";

export interface EncryptedEnvelope {
  version: number;
  algorithm: string;
  key_id: string;
  nonce_b64: string;
  ciphertext_b64: string;
}

export interface KdfParams {
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export interface ConsentReceiptInput {
  receipt_id: string;
  tenant_id: string;
  subject_blind_index: string;
  purpose: string;
  legal_basis: string;
  action: ConsentAction;
  timestamp_utc: string;
  previous_hash?: string | null;
  metadata_canonical?: string | null;
}

export interface ConsentReceipt extends ConsentReceiptInput {
  schema_version: number;
  sha256_hash: string;
  hmac_signature?: string | null;
}

interface FfiEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: string;
}

function defaultLibraryName(): string {
  if (process.platform === "darwin") return "libcrypto_vault_ffi.dylib";
  if (process.platform === "win32") return "crypto_vault_ffi.dll";
  return "libcrypto_vault_ffi.so";
}

function resolveLibraryPath(explicitPath?: string): string {
  if (explicitPath) return explicitPath;
  if (process.env.CRYPTO_VAULT_LIB_PATH) return process.env.CRYPTO_VAULT_LIB_PATH;

  const here = dirname(fileURLToPath(import.meta.url));
  const libName = defaultLibraryName();
  const candidates = [
    resolve(here, "../../../target/release", libName),
    resolve(here, "../../../target/debug", libName),
    resolve(process.cwd(), "target/release", libName),
    resolve(process.cwd(), "target/debug", libName),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return libName;
}

function toCStringBuffer(value: string): Buffer {
  return Buffer.from(`${value}\0`, "utf8");
}

function toBase64(value: Uint8Array | string): string {
  if (typeof value === "string") {
    return Buffer.from(value, "utf8").toString("base64");
  }
  return Buffer.from(value).toString("base64");
}

export class CryptoVault {
  private readonly lib;

  constructor(libraryPath?: string) {
    const resolved = resolveLibraryPath(libraryPath);
    this.lib = dlopen(resolved, {
      cv_version: { args: [], returns: FFIType.ptr },
      cv_encrypt_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_decrypt_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_derive_key_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_blind_index_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_generate_receipt_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_verify_receipt_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_mask_pii_json: { args: [FFIType.ptr], returns: FFIType.ptr },
      cv_free_string: { args: [FFIType.ptr], returns: FFIType.void },
    });
  }

  private consumePtr<T>(ptr: Pointer | null): T {
    if (!ptr) {
      throw new Error("crypto_vault_ffi returned a null pointer");
    }
    try {
      const raw = new CString(ptr).toString();
      const parsed = JSON.parse(raw) as FfiEnvelope<T>;
      if (!parsed.ok || parsed.data === undefined) {
        throw new Error(parsed.error ?? "unknown crypto_vault_ffi error");
      }
      return parsed.data;
    } finally {
      this.lib.symbols.cv_free_string(ptr);
    }
  }

  version(): string {
    const data = this.consumePtr<{ version: string }>(this.lib.symbols.cv_version());
    return data.version;
  }

  encrypt(
    activeKeyId: string,
    keys: Record<string, Uint8Array>,
    plaintext: Uint8Array | string,
    aad: Uint8Array | string = "",
  ): EncryptedEnvelope {
    const encodedKeys: Record<string, string> = {};
    for (const [k, v] of Object.entries(keys)) {
      encodedKeys[k] = toBase64(v);
    }
    const payload = toCStringBuffer(
      JSON.stringify({
        active_key_id: activeKeyId,
        keys: encodedKeys,
        plaintext_b64: toBase64(plaintext),
        aad_b64: toBase64(aad),
      }),
    );
    return this.consumePtr<EncryptedEnvelope>(this.lib.symbols.cv_encrypt_json(payload));
  }

  decrypt(
    activeKeyId: string,
    keys: Record<string, Uint8Array>,
    envelope: EncryptedEnvelope,
    aad: Uint8Array | string = "",
  ): Uint8Array {
    const encodedKeys: Record<string, string> = {};
    for (const [k, v] of Object.entries(keys)) {
      encodedKeys[k] = toBase64(v);
    }
    const payload = toCStringBuffer(
      JSON.stringify({
        active_key_id: activeKeyId,
        keys: encodedKeys,
        envelope,
        aad_b64: toBase64(aad),
      }),
    );
    const data = this.consumePtr<{ plaintext_b64: string }>(
      this.lib.symbols.cv_decrypt_json(payload),
    );
    return new Uint8Array(Buffer.from(data.plaintext_b64, "base64"));
  }

  deriveKeyFromPassphrase(
    passphrase: string,
    salt: Uint8Array | string,
    params?: KdfParams,
  ): Uint8Array {
    const payload = toCStringBuffer(
      JSON.stringify({
        passphrase,
        salt_b64: toBase64(salt),
        params: params ?? null,
      }),
    );
    const data = this.consumePtr<{ key_b64: string }>(
      this.lib.symbols.cv_derive_key_json(payload),
    );
    return new Uint8Array(Buffer.from(data.key_b64, "base64"));
  }

  hmacSha256BlindIndex(value: string, pepper: Uint8Array | string): string {
    const payload = toCStringBuffer(
      JSON.stringify({
        value,
        pepper_b64: toBase64(pepper),
      }),
    );
    const data = this.consumePtr<{ index_hex: string }>(
      this.lib.symbols.cv_blind_index_json(payload),
    );
    return data.index_hex;
  }

  generateConsentReceipt(
    input: ConsentReceiptInput,
    signingKey?: Uint8Array | string,
  ): ConsentReceipt {
    const payload = toCStringBuffer(
      JSON.stringify({
        input,
        signing_key_b64: signingKey !== undefined ? toBase64(signingKey) : null,
      }),
    );
    return this.consumePtr<ConsentReceipt>(
      this.lib.symbols.cv_generate_receipt_json(payload),
    );
  }

  verifyConsentReceipt(
    receipt: ConsentReceipt,
    signingKey?: Uint8Array | string,
  ): boolean {
    const payload = toCStringBuffer(
      JSON.stringify({
        receipt,
        signing_key_b64: signingKey !== undefined ? toBase64(signingKey) : null,
      }),
    );
    const data = this.consumePtr<{ valid: boolean }>(
      this.lib.symbols.cv_verify_receipt_json(payload),
    );
    return data.valid;
  }

  maskPii(value: string, kind: PiiKind = "generic"): string {
    const payload = toCStringBuffer(JSON.stringify({ value, kind }));
    const data = this.consumePtr<{ masked: string }>(
      this.lib.symbols.cv_mask_pii_json(payload),
    );
    return data.masked;
  }
}
