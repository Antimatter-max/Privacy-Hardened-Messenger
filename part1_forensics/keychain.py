"""Building blocks for OS / framework key-protection chains.

Kim et al. (2025) describe the legacy UWP WhatsApp Desktop chain as
DPAPI -> AES key-wrap -> AES-256-GCM -> PBKDF2 (with a UWP app identifier),
protecting an SQLite-SEE (AES-256-OFB) database. That app was replaced by a
WebView2 wrapper in 2025, so these helpers are kept for (a) old installs and
(b) the red-team scan of OUR messenger, whose fallback keystore uses DPAPI.

DPAPI note: `dpapi_unprotect` calls CryptUnprotectData, which only succeeds as
the same Windows user on the same machine (the lab VM). Offline DPAPI needs the
user's master key + password (e.g. dpapick / impacket) - out of scope.
"""
from __future__ import annotations

import ctypes
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

# DPAPI blobs start with version 1 followed by the provider GUID df9d8cd0-1501-11d1-8c7a-00c04fc297eb
DPAPI_MAGIC = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")


def is_dpapi_blob(b: bytes) -> bool:
    return b.startswith(DPAPI_MAGIC)


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(data, len(data))
    b = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    b._buf = buf  # keep alive
    return b


def _call(fn_name: str, data: bytes, entropy: bytes | None) -> bytes:
    if sys.platform != "win32":
        raise OSError("DPAPI is Windows-only")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    out = _Blob()
    ent = ctypes.byref(_blob(entropy)) if entropy else None
    ok = getattr(crypt32, fn_name)(ctypes.byref(_blob(data)), None, ent, None, None, 0x01, ctypes.byref(out))
    if not ok:
        raise OSError(f"{fn_name} failed (wrong user/machine, or not a DPAPI blob)")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def dpapi_unprotect(blob: bytes, entropy: bytes | None = None) -> bytes:
    return _call("CryptUnprotectData", blob, entropy)


def dpapi_protect(data: bytes, entropy: bytes | None = None) -> bytes:
    """Used only by tests and by our own fallback keystore."""
    return _call("CryptProtectData", data, entropy)


def aes_kw_unwrap(kek: bytes, wrapped: bytes) -> bytes:
    return aes_key_unwrap(kek, wrapped)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, ad: bytes | None = None) -> bytes:
    return AESGCM(key).decrypt(nonce, ct_and_tag, ad)


def pbkdf2(password: bytes, salt: bytes, iterations: int, length: int = 32, hash_name: str = "sha256") -> bytes:
    algo = {"sha256": hashes.SHA256(), "sha1": hashes.SHA1(), "sha512": hashes.SHA512()}[hash_name]
    return PBKDF2HMAC(algorithm=algo, length=length, salt=salt, iterations=iterations).derive(password)
