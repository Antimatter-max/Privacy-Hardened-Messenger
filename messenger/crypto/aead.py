"""AES-256-GCM AEAD.

Note for the report: Signal's message encryption (AES-256-CBC + HMAC-SHA256,
encrypt-then-MAC) is already authenticated. AES-GCM is chosen here for
simplicity and speed, not because it is stronger than Signal's construction.
"""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LEN = 32
NONCE_LEN = 12


def encrypt(key: bytes, plaintext: bytes, ad: bytes = b"", nonce: bytes | None = None) -> bytes:
    """Return nonce || ciphertext||tag. A random nonce is used unless one is given."""
    if len(key) != KEY_LEN:
        raise ValueError("AES-256-GCM needs a 32-byte key")
    nonce = nonce if nonce is not None else os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, ad)


def decrypt(key: bytes, blob: bytes, ad: bytes = b"") -> bytes:
    """Raise cryptography.exceptions.InvalidTag if the blob or AD was modified."""
    if len(blob) < NONCE_LEN + 16:
        raise ValueError("ciphertext too short")
    return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], ad)
