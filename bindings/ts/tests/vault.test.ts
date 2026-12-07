import { describe, expect, test } from "bun:test";
import { CryptoVault } from "../src/index";

describe("CryptoVault TypeScript FFI bindings", () => {
  const vault = new CryptoVault();
  const keyV1 = new Uint8Array(32).fill(0x11);
  const keyV2 = new Uint8Array(32).fill(0x22);

  test("returns crate version", () => {
    expect(vault.version()).toBe("0.1.0");
  });

  test("encrypts, rotates keys, and enforces AAD tenant binding", () => {
    const envelope = vault.encrypt("k1", { k1: keyV1 }, "9001015009087", "tenant:za-01");
    expect(envelope.key_id).toBe("k1");
    expect(envelope.algorithm).toBe("XChaCha20-Poly1305");

    // Decrypt using rotated key ring where k2 is active
    const decrypted = vault.decrypt(
      "k2",
      { k1: keyV1, k2: keyV2 },
      envelope,
      "tenant:za-01",
    );
    expect(new TextDecoder().decode(decrypted)).toBe("9001015009087");

    // Wrong tenant AAD must throw
    expect(() =>
      vault.decrypt("k2", { k1: keyV1, k2: keyV2 }, envelope, "tenant:wrong"),
    ).toThrow();
  });

  test("derives deterministic Argon2id key", () => {
    const k1 = vault.deriveKeyFromPassphrase("my-secret-passphrase", "salt-12345678", {
      memory_kib: 1024,
      iterations: 1,
      parallelism: 1,
    });
    const k2 = vault.deriveKeyFromPassphrase("my-secret-passphrase", "salt-12345678", {
      memory_kib: 1024,
      iterations: 1,
      parallelism: 1,
    });
    expect(k1.length).toBe(32);
    expect(Buffer.from(k1).toString("hex")).toBe(Buffer.from(k2).toString("hex"));
  });

  test("computes normalized HMAC-SHA256 blind index", () => {
    const idx1 = vault.hmacSha256BlindIndex("  Alice@Example.COM ", "pepper-v1");
    const idx2 = vault.hmacSha256BlindIndex("alice@example.com", "pepper-v1");
    expect(idx1.length).toBe(64);
    expect(idx1).toBe(idx2);
  });

  test("generates and verifies tamper-evident consent receipts", () => {
    const subjectIdx = vault.hmacSha256BlindIndex("subject@za.org", "pepper-v1");
    const receipt = vault.generateConsentReceipt(
      {
        receipt_id: "rcpt-ts-01",
        tenant_id: "tenant-za-01",
        subject_blind_index: subjectIdx,
        purpose: "onboarding_kyc",
        legal_basis: "POPIA Section 11(1)(a)",
        action: "grant",
        timestamp_utc: "2026-12-07T22:58:05Z",
      },
      "audit-secret",
    );
    expect(vault.verifyConsentReceipt(receipt, "audit-secret")).toBe(true);
    expect(
      vault.verifyConsentReceipt({ ...receipt, purpose: "tampered" }, "audit-secret"),
    ).toBe(false);
  });

  test("masks PII values", () => {
    expect(vault.maskPii("alice@example.com", "email")).toBe("a***e@example.com");
    expect(vault.maskPii("+27821234567", "phone")).toBe("********4567");
  });
});
