library crypto_vault_rs;

import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:ffi/ffi.dart';

/// Exception thrown when a crypto_vault_rs operation fails.
class CryptoVaultException implements Exception {
  final String message;
  const CryptoVaultException(this.message);

  @override
  String toString() => 'CryptoVaultException: $message';
}

typedef _CvVersionNative = ffi.Pointer<Utf8> Function();
typedef _CvVersionDart = ffi.Pointer<Utf8> Function();

typedef _CvJsonCallNative = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);
typedef _CvJsonCallDart = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);

typedef _CvFreeNative = ffi.Void Function(ffi.Pointer<Utf8>);
typedef _CvFreeDart = void Function(ffi.Pointer<Utf8>);

/// Pure-Dart fallback implementing deterministic HMAC-SHA256 blind indexing,
/// tamper-evident SHA-256 consent receipts, and PII masking with exact byte-level
/// parity against `crypto-vault-core`.
class PureDartVaultFallback {
  static const String _receiptDomainSeparator =
      'crypto-vault-rs:consent-receipt:v1';
  static const int receiptSchemaVersion = 1;

  /// Canonicalize a PII string identically to `crypto-vault-core`.
  static String normalizeForBlindIndex(String value) {
    final trimmed = value.trim();
    if (trimmed.isEmpty) return '';
    final collapsed = trimmed.replaceAll(RegExp(r'\s+'), ' ');
    return collapsed.toLowerCase();
  }

  /// Compute deterministic normalized HMAC-SHA256 blind index (64-char hex).
  static String hmacSha256BlindIndex(String value, List<int> pepper) {
    if (pepper.isEmpty) {
      throw const CryptoVaultException('blind index pepper must not be empty');
    }
    final normalized = normalizeForBlindIndex(value);
    if (normalized.isEmpty) {
      throw const CryptoVaultException(
          'blind index value must not be empty after normalization');
    }
    final hmac = crypto_pkg.Hmac(crypto_pkg.sha256, pepper);
    final digest = hmac.convert(utf8.encode(normalized));
    return digest.toString();
  }

  /// Generate a tamper-evident SHA-256 consent receipt in pure Dart.
  static Map<String, dynamic> generateConsentReceipt(
    Map<String, dynamic> input, {
    List<int>? signingKey,
  }) {
    final receiptId = _reqField(input, 'receipt_id');
    final tenantId = _reqField(input, 'tenant_id');
    final subjectBlindIndex = _reqField(input, 'subject_blind_index');
    final purpose = _reqField(input, 'purpose');
    final legalBasis = _reqField(input, 'legal_basis');
    final action = _reqField(input, 'action');
    final timestampUtc = _reqField(input, 'timestamp_utc');
    final previousHash = input['previous_hash'] as String?;
    final metadataCanonical = input['metadata_canonical'] as String?;

    final sha256Hash = _computeReceiptHash(
      schemaVersion: receiptSchemaVersion,
      receiptId: receiptId,
      tenantId: tenantId,
      subjectBlindIndex: subjectBlindIndex,
      purpose: purpose,
      legalBasis: legalBasis,
      action: action,
      timestampUtc: timestampUtc,
      previousHash: previousHash,
      metadataCanonical: metadataCanonical,
    );

    String? hmacSignature;
    if (signingKey != null) {
      if (signingKey.isEmpty) {
        throw const CryptoVaultException('signing key must not be empty');
      }
      hmacSignature = _computeReceiptHmac(sha256Hash, signingKey);
    }

    return {
      'schema_version': receiptSchemaVersion,
      'receipt_id': receiptId,
      'tenant_id': tenantId,
      'subject_blind_index': subjectBlindIndex,
      'purpose': purpose,
      'legal_basis': legalBasis,
      'action': action,
      'timestamp_utc': timestampUtc,
      'previous_hash': previousHash,
      'metadata_canonical': metadataCanonical,
      'sha256_hash': sha256Hash,
      'hmac_signature': hmacSignature,
    };
  }

  /// Verify a tamper-evident SHA-256 consent receipt in pure Dart.
  static bool verifyConsentReceipt(
    Map<String, dynamic> receipt, {
    List<int>? signingKey,
  }) {
    if (receipt['schema_version'] != receiptSchemaVersion) {
      return false;
    }
    final expectedHash = _computeReceiptHash(
      schemaVersion: receipt['schema_version'] as int,
      receiptId: receipt['receipt_id'] as String,
      tenantId: receipt['tenant_id'] as String,
      subjectBlindIndex: receipt['subject_blind_index'] as String,
      purpose: receipt['purpose'] as String,
      legalBasis: receipt['legal_basis'] as String,
      action: receipt['action'] as String,
      timestampUtc: receipt['timestamp_utc'] as String,
      previousHash: receipt['previous_hash'] as String?,
      metadataCanonical: receipt['metadata_canonical'] as String?,
    );
    final actualHash = receipt['sha256_hash'] as String?;
    if (actualHash == null || !_constantTimeEq(expectedHash, actualHash)) {
      return false;
    }

    final actualSig = receipt['hmac_signature'] as String?;
    if (signingKey != null) {
      if (signingKey.isEmpty) {
        throw const CryptoVaultException('signing key must not be empty');
      }
      if (actualSig == null) return false;
      final expectedSig = _computeReceiptHmac(actualHash, signingKey);
      return _constantTimeEq(expectedSig, actualSig);
    }
    return true;
  }

  /// Mask PII identically to `crypto-vault-core`.
  static String maskPii(String value, {String kind = 'generic'}) {
    final trimmed = value.trim();
    if (trimmed.isEmpty) return '';
    switch (kind) {
      case 'email':
        final idx = trimmed.indexOf('@');
        if (idx < 0) return _maskEdges(trimmed, 1, 1);
        final local = trimmed.substring(0, idx);
        final domain = trimmed.substring(idx + 1);
        final runes = local.runes.toList();
        final String maskedLocal;
        if (runes.isEmpty) {
          maskedLocal = '';
        } else if (runes.length == 1) {
          maskedLocal = '*';
        } else if (runes.length == 2) {
          maskedLocal = '${String.fromCharCode(runes[0])}*';
        } else {
          maskedLocal =
              '${String.fromCharCode(runes.first)}${'*' * (runes.length - 2)}${String.fromCharCode(runes.last)}';
        }
        return '$maskedLocal@$domain';
      case 'phone':
        return _maskKeepTail(trimmed, 4);
      case 'national_id':
        return _maskEdges(trimmed, 2, 3);
      case 'card_number':
        final digits =
            trimmed.replaceAll(RegExp(r'[^0-9]'), '');
        if (digits.length <= 4) {
          return '*' * (digits.length < 4 ? 4 : digits.length);
        }
        return '****-****-****-${digits.substring(digits.length - 4)}';
      default:
        return _maskEdges(trimmed, 1, 1);
    }
  }

  static String _reqField(Map<String, dynamic> map, String key) {
    final val = map[key];
    if (val is! String || val.trim().isEmpty) {
      throw CryptoVaultException("receipt field '$key' must not be empty");
    }
    return val;
  }

  static String _computeReceiptHash({
    required int schemaVersion,
    required String receiptId,
    required String tenantId,
    required String subjectBlindIndex,
    required String purpose,
    required String legalBasis,
    required String action,
    required String timestampUtc,
    required String? previousHash,
    required String? metadataCanonical,
  }) {
    final builder = BytesBuilder();
    builder.add(utf8.encode(_receiptDomainSeparator));
    builder.addByte(schemaVersion & 0xff);
    _addLenPrefixed(builder, utf8.encode(receiptId));
    _addLenPrefixed(builder, utf8.encode(tenantId));
    _addLenPrefixed(builder, utf8.encode(subjectBlindIndex));
    _addLenPrefixed(builder, utf8.encode(purpose));
    _addLenPrefixed(builder, utf8.encode(legalBasis));
    _addLenPrefixed(builder, utf8.encode(action));
    _addLenPrefixed(builder, utf8.encode(timestampUtc));
    _addOptionalLenPrefixed(
        builder, previousHash != null ? utf8.encode(previousHash) : null);
    _addOptionalLenPrefixed(builder,
        metadataCanonical != null ? utf8.encode(metadataCanonical) : null);
    return crypto_pkg.sha256.convert(builder.toBytes()).toString();
  }

  static void _addLenPrefixed(BytesBuilder builder, List<int> data) {
    final lenBytes = ByteData(8)..setUint64(0, data.length, Endian.big);
    builder.add(lenBytes.buffer.asUint8List());
    builder.add(data);
  }

  static void _addOptionalLenPrefixed(BytesBuilder builder, List<int>? data) {
    if (data != null) {
      builder.addByte(1);
      _addLenPrefixed(builder, data);
    } else {
      builder.addByte(0);
    }
  }

  static String _computeReceiptHmac(String sha256Hash, List<int> key) {
    final hmac = crypto_pkg.Hmac(crypto_pkg.sha256, key);
    final payload = <int>[
      ...utf8.encode(_receiptDomainSeparator),
      ...utf8.encode(sha256Hash),
    ];
    return hmac.convert(payload).toString();
  }

  static bool _constantTimeEq(String a, String b) {
    final ba = utf8.encode(a);
    final bb = utf8.encode(b);
    if (ba.length != bb.length) return false;
    var diff = 0;
    for (var i = 0; i < ba.length; i++) {
      diff |= ba[i] ^ bb[i];
    }
    return diff == 0;
  }

  static String _maskKeepTail(String value, int keepTail) {
    final runes = value.runes.toList();
    if (runes.length <= keepTail) return '*' * runes.length;
    final maskLen = runes.length - keepTail;
    final tail = String.fromCharCodes(runes.sublist(maskLen));
    return '${'*' * maskLen}$tail';
  }

  static String _maskEdges(String value, int keepHead, int keepTail) {
    final runes = value.runes.toList();
    if (runes.length <= keepHead + keepTail) return '*' * runes.length;
    final head = String.fromCharCodes(runes.sublist(0, keepHead));
    final tail = String.fromCharCodes(runes.sublist(runes.length - keepTail));
    return '$head${'*' * (runes.length - keepHead - keepTail)}$tail';
  }
}

/// Polyglot POPIA/GDPR cryptography vault using `dart:ffi` to `libcrypto_vault_ffi`
/// with automatic pure-Dart fallback for blind indexing, consent receipts, and PII masking.
class CryptoVault {
  final ffi.DynamicLibrary? _lib;
  late final _CvVersionDart? _cvVersion;
  late final _CvJsonCallDart? _cvEncrypt;
  late final _CvJsonCallDart? _cvDecrypt;
  late final _CvJsonCallDart? _cvDeriveKey;
  late final _CvJsonCallDart? _cvBlindIndex;
  late final _CvJsonCallDart? _cvGenerateReceipt;
  late final _CvJsonCallDart? _cvVerifyReceipt;
  late final _CvJsonCallDart? _cvMaskPii;
  late final _CvFreeDart? _cvFree;

  bool get isNativeLoaded => _lib != null;

  CryptoVault({String? libraryPath, bool forcePureDartFallback = false})
      : _lib = forcePureDartFallback ? null : _tryLoadLibrary(libraryPath) {
    final lib = _lib;
    if (lib != null) {
      _cvVersion =
          lib.lookupFunction<_CvVersionNative, _CvVersionDart>('cv_version');
      _cvEncrypt = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_encrypt_json');
      _cvDecrypt = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_decrypt_json');
      _cvDeriveKey = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_derive_key_json');
      _cvBlindIndex = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_blind_index_json');
      _cvGenerateReceipt =
          lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
              'cv_generate_receipt_json');
      _cvVerifyReceipt = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_verify_receipt_json');
      _cvMaskPii = lib.lookupFunction<_CvJsonCallNative, _CvJsonCallDart>(
          'cv_mask_pii_json');
      _cvFree =
          lib.lookupFunction<_CvFreeNative, _CvFreeDart>('cv_free_string');
    } else {
      _cvVersion = null;
      _cvEncrypt = null;
      _cvDecrypt = null;
      _cvDeriveKey = null;
      _cvBlindIndex = null;
      _cvGenerateReceipt = null;
      _cvVerifyReceipt = null;
      _cvMaskPii = null;
      _cvFree = null;
    }
  }

  static String _defaultLibName() {
    if (Platform.isMacOS) return 'libcrypto_vault_ffi.dylib';
    if (Platform.isWindows) return 'crypto_vault_ffi.dll';
    return 'libcrypto_vault_ffi.so';
  }

  static ffi.DynamicLibrary? _tryLoadLibrary(String? explicitPath) {
    final candidates = <String>[];
    if (explicitPath != null && explicitPath.isNotEmpty) {
      candidates.add(explicitPath);
    }
    final envPath = Platform.environment['CRYPTO_VAULT_LIB_PATH'];
    if (envPath != null && envPath.isNotEmpty) {
      candidates.add(envPath);
    }
    final libName = _defaultLibName();
    final cwd = Directory.current.path;
    candidates.addAll([
      '$cwd/../../target/release/$libName',
      '$cwd/../../target/debug/$libName',
      '$cwd/target/release/$libName',
      '$cwd/target/debug/$libName',
      libName,
    ]);

    for (final path in candidates) {
      if (path == libName || File(path).existsSync()) {
        try {
          return ffi.DynamicLibrary.open(path);
        } catch (_) {
          // Try next candidate
        }
      }
    }
    return null;
  }

  dynamic _consumePtr(ffi.Pointer<Utf8> ptr) {
    if (ptr == ffi.nullptr) {
      throw const CryptoVaultException(
          'crypto_vault_ffi returned a null pointer');
    }
    try {
      final raw = ptr.toDartString();
      final decoded = jsonDecode(raw) as Map<String, dynamic>;
      if (decoded['ok'] != true) {
        throw CryptoVaultException(
            (decoded['error'] as String?) ?? 'unknown crypto_vault_ffi error');
      }
      return decoded['data'];
    } finally {
      _cvFree?.call(ptr);
    }
  }

  dynamic _callNative(_CvJsonCallDart? fn, Map<String, dynamic> payload) {
    if (fn == null) {
      throw const CryptoVaultException(
          'native libcrypto_vault_ffi is not loaded');
    }
    final ptr = jsonEncode(payload).toNativeUtf8();
    try {
      return _consumePtr(fn(ptr));
    } finally {
      malloc.free(ptr);
    }
  }

  String version() {
    final fn = _cvVersion;
    if (fn == null) return '0.1.0-pure-dart';
    final data = _consumePtr(fn()) as Map<String, dynamic>;
    return data['version'] as String;
  }

  Map<String, dynamic> encrypt({
    required String activeKeyId,
    required Map<String, List<int>> keys,
    required List<int> plaintext,
    List<int> aad = const [],
  }) {
    final data = _callNative(_cvEncrypt, {
      'active_key_id': activeKeyId,
      'keys': keys.map((k, v) => MapEntry(k, base64Encode(v))),
      'plaintext_b64': base64Encode(plaintext),
      'aad_b64': base64Encode(aad),
    });
    return Map<String, dynamic>.from(data as Map);
  }

  Uint8List decrypt({
    required String activeKeyId,
    required Map<String, List<int>> keys,
    required Map<String, dynamic> envelope,
    List<int> aad = const [],
  }) {
    final data = _callNative(_cvDecrypt, {
      'active_key_id': activeKeyId,
      'keys': keys.map((k, v) => MapEntry(k, base64Encode(v))),
      'envelope': envelope,
      'aad_b64': base64Encode(aad),
    }) as Map<String, dynamic>;
    return base64Decode(data['plaintext_b64'] as String);
  }

  Uint8List deriveKeyFromPassphrase({
    required String passphrase,
    required List<int> salt,
    Map<String, int>? params,
  }) {
    final data = _callNative(_cvDeriveKey, {
      'passphrase': passphrase,
      'salt_b64': base64Encode(salt),
      'params': params,
    }) as Map<String, dynamic>;
    return base64Decode(data['key_b64'] as String);
  }

  String hmacSha256BlindIndex(String value, List<int> pepper) {
    if (_cvBlindIndex == null) {
      return PureDartVaultFallback.hmacSha256BlindIndex(value, pepper);
    }
    final data = _callNative(_cvBlindIndex, {
      'value': value,
      'pepper_b64': base64Encode(pepper),
    }) as Map<String, dynamic>;
    return data['index_hex'] as String;
  }

  Map<String, dynamic> generateConsentReceipt(
    Map<String, dynamic> input, {
    List<int>? signingKey,
  }) {
    if (_cvGenerateReceipt == null) {
      return PureDartVaultFallback.generateConsentReceipt(input,
          signingKey: signingKey);
    }
    final data = _callNative(_cvGenerateReceipt, {
      'input': input,
      'signing_key_b64': signingKey != null ? base64Encode(signingKey) : null,
    });
    return Map<String, dynamic>.from(data as Map);
  }

  bool verifyConsentReceipt(
    Map<String, dynamic> receipt, {
    List<int>? signingKey,
  }) {
    if (_cvVerifyReceipt == null) {
      return PureDartVaultFallback.verifyConsentReceipt(receipt,
          signingKey: signingKey);
    }
    final data = _callNative(_cvVerifyReceipt, {
      'receipt': receipt,
      'signing_key_b64': signingKey != null ? base64Encode(signingKey) : null,
    }) as Map<String, dynamic>;
    return data['valid'] as bool;
  }

  String maskPii(String value, {String kind = 'generic'}) {
    if (_cvMaskPii == null) {
      return PureDartVaultFallback.maskPii(value, kind: kind);
    }
    final data = _callNative(_cvMaskPii, {
      'value': value,
      'kind': kind,
    }) as Map<String, dynamic>;
    return data['masked'] as String;
  }
}
