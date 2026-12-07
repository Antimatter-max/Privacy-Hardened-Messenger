"""Hardware-bound local key storage (Improvement 2).

The client state (identity key, prekeys, ratchet states) is encrypted with a
random 32-byte data-encryption key (DEK) under AES-256-GCM. The DEK itself is
wrapped by one of three backends:

  tpm    RSA-2048 OAEP-SHA256 with a NON-EXPORTABLE key that lives in the TPM,
         via the Windows "Microsoft Platform Crypto Provider" (NCrypt). The
         key file Windows keeps on disk is itself sealed to this machine's
         TPM, so an offline disk image (our endpoint adversary) cannot unwrap
         the DEK - even with the user's password.
  dpapi  Windows DPAPI (CryptProtectData). Weaker: an offline attacker with
         the user's password (or a live process as the user) can unwrap it.
         This is what Signal/WhatsApp-style desktop apps rely on [1][2].
  plain  DEK stored next to the data. Only for tests and as the "before"
         baseline in the red-team.

What this does NOT protect against (stated in the threat model): malware
running as the user on the unlocked machine can ask the TPM to unwrap the DEK,
exactly as our client does. Python cannot reliably wipe memory; the DEK is
kept in a bytearray and overwritten on `close()` as a best effort.

File format (JSON):
  {"v": 1, "backend": "tpm", "key_name": "...", "wrapped_dek": b64,
   "nonce": b64, "ct": b64}            AD = canonical JSON of the header fields
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
import uuid
from ctypes import wintypes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT_VERSION = 1
PCP = "Microsoft Platform Crypto Provider"
NCRYPT_PAD_OAEP_FLAG = 0x4
NTE_BAD_KEYSET = 0x80090016


class KeystoreError(Exception):
    pass


# --------------------------------------------------------------------------
# Backends: wrap / unwrap a 32-byte DEK
# --------------------------------------------------------------------------
class PlainBackend:
    name = "plain"

    def __init__(self, key_name: str | None = None):
        self.key_name = key_name or ""

    def wrap(self, dek: bytes) -> bytes:
        return dek

    def unwrap(self, blob: bytes) -> bytes:
        return blob

    def destroy(self) -> None:
        pass


class DpapiBackend:
    name = "dpapi"
    ENTROPY = b"messenger-dek-v1"

    def __init__(self, key_name: str | None = None):
        self.key_name = key_name or ""

    def wrap(self, dek: bytes) -> bytes:
        from part1_forensics.keychain import dpapi_protect
        return dpapi_protect(dek, self.ENTROPY)

    def unwrap(self, blob: bytes) -> bytes:
        from part1_forensics.keychain import dpapi_unprotect
        try:
            return dpapi_unprotect(blob, self.ENTROPY)
        except OSError as e:
            raise KeystoreError(str(e)) from e

    def destroy(self) -> None:
        pass


class _OaepInfo(ctypes.Structure):
    _fields_ = [("pszAlgId", wintypes.LPCWSTR), ("pbLabel", ctypes.c_void_p), ("cbLabel", wintypes.ULONG)]


class TpmBackend:
    """Persisted, non-exportable RSA key in the TPM (Windows PCP KSP)."""
    name = "tpm"

    def __init__(self, key_name: str | None = None):
        if sys.platform != "win32":
            raise KeystoreError("TPM backend needs Windows")
        self.key_name = key_name or f"messenger-{uuid.uuid4()}"
        self._nc = ctypes.WinDLL("ncrypt")
        for fn in ("NCryptOpenStorageProvider", "NCryptOpenKey", "NCryptCreatePersistedKey",
                   "NCryptSetProperty", "NCryptFinalizeKey", "NCryptEncrypt", "NCryptDecrypt",
                   "NCryptDeleteKey", "NCryptFreeObject"):
            getattr(self._nc, fn).restype = ctypes.c_long

    # -- helpers ---------------------------------------------------------------
    def _check(self, status: int, what: str) -> None:
        if status != 0:
            raise KeystoreError(f"{what} failed: 0x{status & 0xffffffff:08x}")

    def _provider(self) -> ctypes.c_void_p:
        h = ctypes.c_void_p()
        self._check(self._nc.NCryptOpenStorageProvider(ctypes.byref(h), PCP, 0), "open TPM provider")
        return h

    def _key(self, create: bool) -> tuple[ctypes.c_void_p, ctypes.c_void_p]:
        prov = self._provider()
        key = ctypes.c_void_p()
        st = self._nc.NCryptOpenKey(prov, ctypes.byref(key), self.key_name, 0, 0)
        if st == 0:
            return prov, key
        if (st & 0xffffffff) != NTE_BAD_KEYSET or not create:
            self._nc.NCryptFreeObject(prov)
            self._check(st, f"open TPM key {self.key_name}")
        try:
            self._check(self._nc.NCryptCreatePersistedKey(prov, ctypes.byref(key), "RSA", self.key_name, 0, 0),
                        "create TPM key")
            length = wintypes.DWORD(2048)
            self._check(self._nc.NCryptSetProperty(key, "Length", ctypes.byref(length), 4, 0), "set key length")
            # Export policy is left at its default (0 = not exportable).
            self._check(self._nc.NCryptFinalizeKey(key, 0), "finalize TPM key")
        except KeystoreError:
            self._nc.NCryptFreeObject(prov)
            raise
        return prov, key

    def _crypt(self, fn_name: str, data: bytes, create: bool) -> bytes:
        prov, key = self._key(create)
        try:
            info = _OaepInfo("SHA256", None, 0)
            fn = getattr(self._nc, fn_name)
            n = wintypes.DWORD()
            self._check(fn(key, data, len(data), ctypes.byref(info), None, 0, ctypes.byref(n),
                           NCRYPT_PAD_OAEP_FLAG), f"{fn_name} (size)")
            out = ctypes.create_string_buffer(n.value)
            self._check(fn(key, data, len(data), ctypes.byref(info), out, n, ctypes.byref(n),
                           NCRYPT_PAD_OAEP_FLAG), fn_name)
            return out.raw[: n.value]
        finally:
            self._nc.NCryptFreeObject(key)
            self._nc.NCryptFreeObject(prov)

    # -- API -------------------------------------------------------------------
    def wrap(self, dek: bytes) -> bytes:
        return self._crypt("NCryptEncrypt", dek, create=True)

    def unwrap(self, blob: bytes) -> bytes:
        return self._crypt("NCryptDecrypt", blob, create=False)

    def destroy(self) -> None:
        """Delete the TPM key (crypto-shreds every file wrapped with it)."""
        prov, key = self._key(create=False)
        st = self._nc.NCryptDeleteKey(key, 0)  # frees the key handle
        self._nc.NCryptFreeObject(prov)
        self._check(st, "delete TPM key")


BACKENDS = {"tpm": TpmBackend, "dpapi": DpapiBackend, "plain": PlainBackend}


def tpm_available() -> bool:
    try:
        b = TpmBackend()
        b._nc.NCryptFreeObject(b._provider())
        return True
    except Exception:
        return False


def best_backend() -> str:
    if tpm_available():
        return "tpm"
    return "dpapi" if sys.platform == "win32" else "plain"


# --------------------------------------------------------------------------
# Sealed file
# --------------------------------------------------------------------------
def _ad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


class SealedFile:
    """Encrypt/decrypt one state file. The DEK is unwrapped once per session
    (a TPM operation is ~10-100 ms) and reused for every save."""

    def __init__(self, backend, dek: bytearray, wrapped: bytes):
        self.backend, self._dek, self._wrapped = backend, dek, wrapped

    @classmethod
    def create(cls, backend_name: str, key_name: str | None = None) -> "SealedFile":
        backend = BACKENDS[backend_name](key_name)
        dek = bytearray(os.urandom(32))
        return cls(backend, dek, backend.wrap(bytes(dek)))

    @classmethod
    def open(cls, blob: bytes) -> tuple["SealedFile", bytes]:
        env = json.loads(blob)
        if env.get("v") != FORMAT_VERSION:
            raise KeystoreError("unknown keystore format")
        backend = BACKENDS[env["backend"]](env["key_name"])
        wrapped = base64.b64decode(env["wrapped_dek"])
        dek = bytearray(backend.unwrap(wrapped))
        sf = cls(backend, dek, wrapped)
        try:
            pt = AESGCM(bytes(dek)).decrypt(base64.b64decode(env["nonce"]), base64.b64decode(env["ct"]),
                                            _ad(sf._header()))
        except Exception as e:
            sf.close()
            raise KeystoreError("state file failed authentication (tampered or wrong key)") from e
        return sf, pt

    def _header(self) -> dict:
        return {"v": FORMAT_VERSION, "backend": self.backend.name, "key_name": self.backend.key_name,
                "wrapped_dek": base64.b64encode(self._wrapped).decode()}

    def seal(self, plaintext: bytes) -> bytes:
        if not self._dek:
            raise KeystoreError("keystore closed")
        h = self._header()
        nonce = os.urandom(12)
        ct = AESGCM(bytes(self._dek)).encrypt(nonce, plaintext, _ad(h))
        return json.dumps({**h, "nonce": base64.b64encode(nonce).decode(),
                           "ct": base64.b64encode(ct).decode()}).encode()

    def close(self) -> None:
        for i in range(len(self._dek)):
            self._dek[i] = 0
        self._dek = bytearray()
