import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault_rs/crypto_vault_rs.dart';
import 'package:test/test.dart';

void main() {
  group('CryptoVault dart:ffi bindings', () {
    final vault = CryptoVault();
    final keyV1 = Uint8List.fromList(List<int>.filled(32, 0x11));
    final keyV2 = Uint8List.fromList(List<int>.filled(32, 0x22));

    test('loads native library and returns version', () {
      expect(vault.isNativeLoaded, isTrue);
      expect(vault.version(), equals('0.1.0'));
    });

    test('encrypts, rotates keys, and enforces AAD tenant binding', () {
      final env = vault.encrypt(
        activeKeyId: 'k1',
        keys: {'k1': keyV1},
        plaintext: utf8.encode('9001015009087'),
        aad: utf8.encode('tenant:za-01'),
      );
      expect(env['key_id'], equals('k1'));

      final decrypted = vault.decrypt(
        activeKeyId: 'k2',
        keys: {'k1': keyV1, 'k2': keyV2},
        envelope: env,
        aad: utf8.encode('tenant:za-01'),
      );
      expect(utf8.decode(decrypted), equals('9001015009087'));

      expect(
        () => vault.decrypt(
          activeKeyId: 'k2',
          keys: {'k1': keyV1, 'k2': keyV2},
          envelope: env,
          aad: utf8.encode('tenant:wrong'),
        ),
        throwsA(isA<CryptoVaultException>()),
      );
    });

    test('derives deterministic Argon2id key', () {
      final params = {'memory_kib': 1024, 'iterations': 1, 'parallelism': 1};
      final k1 = vault.deriveKeyFromPassphrase(
        passphrase: 'passphrase-dart',
        salt: utf8.encode('salt-12345678'),
        params: params,
      );
      final k2 = vault.deriveKeyFromPassphrase(
        passphrase: 'passphrase-dart',
        salt: utf8.encode('salt-12345678'),
        params: params,
      );
      expect(k1.length, equals(32));
      expect(k1, equals(k2));
    });
  });

  group('Pure-Dart fallback parity with Rust FFI', () {
    final nativeVault = CryptoVault();
    final pureVault = CryptoVault(forcePureDartFallback: true);

    test('blind index matches native Rust FFI byte-for-byte', () {
      final pepper = utf8.encode('popia-pepper-v1');
      final nativeIdx =
          nativeVault.hmacSha256BlindIndex('  Alice@Example.COM ', pepper);
      final pureIdx =
          pureVault.hmacSha256BlindIndex('  Alice@Example.COM ', pepper);
      expect(pureIdx, equals(nativeIdx));
      expect(pureIdx.length, equals(64));
    });

    test('consent receipt hash and HMAC match native Rust FFI byte-for-byte',
        () {
      final signingKey = utf8.encode('audit-secret');
      final input = <String, dynamic>{
        'receipt_id': 'rcpt-dart-01',
        'tenant_id': 'tenant-za-01',
        'subject_blind_index': pureVault.hmacSha256BlindIndex(
            'subject@za.org', utf8.encode('pepper')),
        'purpose': 'kyc_verification',
        'legal_basis': 'POPIA Section 11(1)(a)',
        'action': 'grant',
        'timestamp_utc': '2026-12-07T22:58:05Z',
        'previous_hash': null,
        'metadata_canonical': '{"channel":"mobile"}',
      };
      final nativeReceipt =
          nativeVault.generateConsentReceipt(input, signingKey: signingKey);
      final pureReceipt =
          pureVault.generateConsentReceipt(input, signingKey: signingKey);

      expect(pureReceipt['sha256_hash'], equals(nativeReceipt['sha256_hash']));
      expect(pureReceipt['hmac_signature'],
          equals(nativeReceipt['hmac_signature']));
      expect(
          pureVault.verifyConsentReceipt(nativeReceipt, signingKey: signingKey),
          isTrue);
      expect(
          nativeVault.verifyConsentReceipt(pureReceipt, signingKey: signingKey),
          isTrue);
    });

    test('PII masking matches native Rust FFI', () {
      expect(pureVault.maskPii('alice@example.com', kind: 'email'),
          equals(nativeVault.maskPii('alice@example.com', kind: 'email')));
      expect(pureVault.maskPii('+27821234567', kind: 'phone'),
          equals(nativeVault.maskPii('+27821234567', kind: 'phone')));
      expect(pureVault.maskPii('9001015009087', kind: 'national_id'),
          equals(nativeVault.maskPii('9001015009087', kind: 'national_id')));
    });
  });
}
