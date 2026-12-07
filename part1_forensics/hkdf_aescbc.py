"""Rebuild a message key with HKDF and decrypt AES-CBC, as described for the
WhatsApp Web client by Kim et al. (2025): key = HKDF(IKM, salt, info) and
messages are AES-128-CBC.

Hash, key length and info are parameters (set in the profile JSON) because
they must be taken from the paper / confirmed on our lab data, not guessed.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HASHES = {"sha256": hashes.SHA256, "sha512": hashes.SHA512, "sha1": hashes.SHA1}


def derive_key(ikm: bytes, salt: bytes | None, info: bytes | None, length: int = 16,
               hash_name: str = "sha256") -> bytes:
    return HKDF(algorithm=HASHES[hash_name](), length=length, salt=salt, info=info).derive(ikm)


def cbc_decrypt(key: bytes, iv: bytes, ct: bytes, pkcs7: bool = True) -> bytes:
    if len(iv) != 16 or len(ct) % 16:
        raise ValueError("bad IV or ciphertext length for AES-CBC")
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = d.update(ct) + d.finalize()
    if pkcs7:
        u = padding.PKCS7(128).unpadder()
        pt = u.update(pt) + u.finalize()  # raises ValueError on wrong key (bad padding)
    return pt


def cbc_encrypt(key: bytes, iv: bytes, pt: bytes) -> bytes:
    """Only used to build synthetic test vectors."""
    p = padding.PKCS7(128).padder()
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(p.update(pt) + p.finalize()) + e.finalize()
