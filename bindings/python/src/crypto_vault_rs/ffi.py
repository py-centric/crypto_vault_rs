"""ctypes FFI bridge to libcrypto_vault_ffi."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
from pathlib import Path
from typing import Any


class CryptoVaultError(RuntimeError):
    """Raised when the native crypto_vault_ffi library reports an error."""


def _default_lib_name() -> str:
    if sys.platform == "darwin":
        return "libcrypto_vault_ffi.dylib"
    if sys.platform == "win32":
        return "crypto_vault_ffi.dll"
    return "libcrypto_vault_ffi.so"


def _resolve_lib_path(explicit_path: str | Path | None = None) -> str:
    if explicit_path is not None:
        return str(explicit_path)
    env_path = os.environ.get("CRYPTO_VAULT_LIB_PATH")
    if env_path:
        return env_path

    lib_name = _default_lib_name()
    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / "target" / "release" / lib_name,
        repo_root / "target" / "debug" / lib_name,
        Path.cwd() / ".." / ".." / "target" / "release" / lib_name,
        Path.cwd() / ".." / ".." / "target" / "debug" / lib_name,
        Path.cwd() / "target" / "release" / lib_name,
        Path.cwd() / "target" / "debug" / lib_name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return lib_name


def _b64(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.b64encode(raw).decode("ascii")


class CryptoVault:
    """POPIA/GDPR cryptography vault backed by Rust libcrypto_vault_ffi via ctypes."""

    def __init__(self, library_path: str | Path | None = None) -> None:
        resolved = _resolve_lib_path(library_path)
        self._lib = ctypes.CDLL(resolved)

        self._lib.cv_version.argtypes = []
        self._lib.cv_version.restype = ctypes.c_void_p

        for fn_name in (
            "cv_encrypt_json",
            "cv_decrypt_json",
            "cv_derive_key_json",
            "cv_blind_index_json",
            "cv_generate_receipt_json",
            "cv_verify_receipt_json",
            "cv_mask_pii_json",
        ):
            fn = getattr(self._lib, fn_name)
            fn.argtypes = [ctypes.c_char_p]
            fn.restype = ctypes.c_void_p

        self._lib.cv_free_string.argtypes = [ctypes.c_void_p]
        self._lib.cv_free_string.restype = None

    def _consume_ptr(self, ptr: int | None) -> Any:
        if not ptr:
            raise CryptoVaultError("crypto_vault_ffi returned a null pointer")
        try:
            raw_bytes = ctypes.cast(ptr, ctypes.c_char_p).value
            if raw_bytes is None:
                raise CryptoVaultError("crypto_vault_ffi returned empty C string")
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if not parsed.get("ok"):
                raise CryptoVaultError(parsed.get("error", "unknown crypto_vault_ffi error"))
            return parsed["data"]
        finally:
            self._lib.cv_free_string(ptr)

    def _call_json(self, fn_name: str, payload: dict[str, Any]) -> Any:
        fn = getattr(self._lib, fn_name)
        encoded = json.dumps(payload).encode("utf-8")
        return self._consume_ptr(fn(encoded))

    def version(self) -> str:
        data = self._consume_ptr(self._lib.cv_version())
        return str(data["version"])

    def encrypt(
        self,
        active_key_id: str,
        keys: dict[str, bytes],
        plaintext: bytes | str,
        aad: bytes | str = b"",
    ) -> dict[str, Any]:
        return self._call_json(
            "cv_encrypt_json",
            {
                "active_key_id": active_key_id,
                "keys": {kid: _b64(val) for kid, val in keys.items()},
                "plaintext_b64": _b64(plaintext),
                "aad_b64": _b64(aad),
            },
        )

    def decrypt(
        self,
        active_key_id: str,
        keys: dict[str, bytes],
        envelope: dict[str, Any],
        aad: bytes | str = b"",
    ) -> bytes:
        data = self._call_json(
            "cv_decrypt_json",
            {
                "active_key_id": active_key_id,
                "keys": {kid: _b64(val) for kid, val in keys.items()},
                "envelope": envelope,
                "aad_b64": _b64(aad),
            },
        )
        return base64.b64decode(data["plaintext_b64"])

    def derive_key_from_passphrase(
        self,
        passphrase: str,
        salt: bytes | str,
        params: dict[str, int] | None = None,
    ) -> bytes:
        data = self._call_json(
            "cv_derive_key_json",
            {
                "passphrase": passphrase,
                "salt_b64": _b64(salt),
                "params": params,
            },
        )
        return base64.b64decode(data["key_b64"])

    def hmac_sha256_blind_index(self, value: str, pepper: bytes | str) -> str:
        data = self._call_json(
            "cv_blind_index_json",
            {
                "value": value,
                "pepper_b64": _b64(pepper),
            },
        )
        return str(data["index_hex"])

    def generate_consent_receipt(
        self,
        receipt_input: dict[str, Any],
        signing_key: bytes | str | None = None,
    ) -> dict[str, Any]:
        return self._call_json(
            "cv_generate_receipt_json",
            {
                "input": receipt_input,
                "signing_key_b64": _b64(signing_key) if signing_key is not None else None,
            },
        )

    def verify_consent_receipt(
        self,
        receipt: dict[str, Any],
        signing_key: bytes | str | None = None,
    ) -> bool:
        data = self._call_json(
            "cv_verify_receipt_json",
            {
                "receipt": receipt,
                "signing_key_b64": _b64(signing_key) if signing_key is not None else None,
            },
        )
        return bool(data["valid"])

    def mask_pii(self, value: str, kind: str = "generic") -> str:
        data = self._call_json(
            "cv_mask_pii_json",
            {
                "value": value,
                "kind": kind,
            },
        )
        return str(data["masked"])
