"""Thin wrappers around X25519, Ed25519, ML-KEM-768 and HKDF.

Identity = one X25519 key (for DH) + one Ed25519 key (for signing prekeys).
Signal uses a single key with XEdDSA; two keys is simpler and equivalent for
our security argument (the signing key is bound to the DH key in the AD).
"""
import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

X25519_LEN = 32
MLKEM768_PK_LEN = 1184
MLKEM768_CT_LEN = 1088
KEY_ID_LEN = 8


# ---- X25519 ----------------------------------------------------------------
def x_gen() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def x_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


def dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


# ---- Ed25519 ---------------------------------------------------------------
def sig_gen() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def sig_pub(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


def sign(priv: Ed25519PrivateKey, msg: bytes) -> bytes:
    return priv.sign(msg)


def verify(pub: bytes, sig: bytes, msg: bytes) -> None:
    """Raise cryptography.exceptions.InvalidSignature on failure."""
    Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)


# ---- ML-KEM-768 (FIPS 203) -------------------------------------------------
def kem_gen() -> MLKEM768PrivateKey:
    return MLKEM768PrivateKey.generate()


def kem_pub(priv: MLKEM768PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


def kem_encap(pub: bytes) -> tuple[bytes, bytes]:
    """Return (shared_secret, ciphertext)."""
    return MLKEM768PublicKey.from_public_bytes(pub).encapsulate()


def kem_decap(priv: MLKEM768PrivateKey, ct: bytes) -> bytes:
    return priv.decapsulate(ct)


# ---- KDFs ------------------------------------------------------------------
def hkdf(ikm: bytes, length: int, info: bytes, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def key_id(pub: bytes) -> bytes:
    """Hashed key ID (Improvement 1): unlike WhatsApp's incrementing IDs it
    reveals nothing about platform, batch size or device age."""
    return hashlib.sha256(b"keyid" + pub).digest()[:KEY_ID_LEN]


@dataclass
class IdentityKeyPair:
    dh_priv: X25519PrivateKey
    sig_priv: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        return cls(x_gen(), sig_gen())

    @property
    def dh_pub(self) -> bytes:
        return x_pub(self.dh_priv)

    @property
    def sig_pub(self) -> bytes:
        return sig_pub(self.sig_priv)

    @property
    def public(self) -> bytes:
        """64-byte encoding used in the associated data."""
        return self.dh_pub + self.sig_pub
