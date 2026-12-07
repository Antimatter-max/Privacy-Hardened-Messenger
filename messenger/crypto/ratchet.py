"""Double Ratchet (Perrin & Marlinspike, 2016), with AES-256-GCM.

KDF_RK(rk, dh_out) = HKDF(salt=rk, ikm=dh_out, info="DR_RK") -> (rk', ck)
KDF_CK(ck)         = (HMAC(ck, 0x02) -> ck', HMAC(ck, 0x01) -> mk)
Message key mk     -> HKDF(mk, info="DR_MSG") -> 32-byte AES key + 12-byte nonce
                      (deterministic nonce is safe: every mk is used once).

Wire format of one message: header (40 B) || AES-GCM ciphertext+tag.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import primitives as p

MAX_SKIP = 1000
_HDR = struct.Struct("!32sII")
HEADER_LEN = _HDR.size  # 40


class RatchetError(Exception):
    pass


@dataclass(frozen=True)
class Header:
    dh: bytes
    pn: int
    n: int

    def to_bytes(self) -> bytes:
        return _HDR.pack(self.dh, self.pn, self.n)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Header":
        if len(data) < HEADER_LEN:
            raise RatchetError("message too short")
        return cls(*_HDR.unpack_from(data))


def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    out = p.hkdf(dh_out, 64, b"DR_RK", salt=rk)
    return out[:32], out[32:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    return p.hmac_sha256(ck, b"\x02"), p.hmac_sha256(ck, b"\x01")


def _seal(mk: bytes, pt: bytes, ad: bytes) -> bytes:
    km = p.hkdf(mk, 44, b"DR_MSG", salt=b"\x00" * 32)
    return AESGCM(km[:32]).encrypt(km[32:], pt, ad)


def _open(mk: bytes, ct: bytes, ad: bytes) -> bytes:
    km = p.hkdf(mk, 44, b"DR_MSG", salt=b"\x00" * 32)
    return AESGCM(km[:32]).decrypt(km[32:], ct, ad)


@dataclass
class RatchetState:
    dhs: object                     # our current X25519 private key
    dhr: bytes | None               # their current ratchet public key
    rk: bytes
    cks: bytes | None = None
    ckr: bytes | None = None
    ns: int = 0
    nr: int = 0
    pn: int = 0
    skipped: dict[tuple[bytes, int], bytes] = field(default_factory=dict)

    # -- initialisation -----------------------------------------------------
    @classmethod
    def init_initiator(cls, sk: bytes, their_spk: bytes) -> "RatchetState":
        dhs = p.x_gen()
        rk, cks = kdf_rk(sk, p.dh(dhs, their_spk))
        return cls(dhs=dhs, dhr=their_spk, rk=rk, cks=cks)

    @classmethod
    def init_responder(cls, sk: bytes, spk_priv) -> "RatchetState":
        return cls(dhs=spk_priv, dhr=None, rk=sk)

    @property
    def dh_pub(self) -> bytes:
        return p.x_pub(self.dhs)

    # -- encrypt --------------------------------------------------------------
    def encrypt(self, plaintext: bytes, ad: bytes) -> bytes:
        if self.cks is None:
            raise RatchetError("no sending chain yet (responder must receive first)")
        self.cks, mk = kdf_ck(self.cks)
        hdr = Header(self.dh_pub, self.pn, self.ns).to_bytes()
        self.ns += 1
        return hdr + _seal(mk, plaintext, ad + hdr)

    # -- decrypt --------------------------------------------------------------
    def decrypt(self, message: bytes, ad: bytes) -> bytes:
        """Decrypt; on any failure the state is left unchanged."""
        hdr = Header.from_bytes(message)
        raw_hdr, ct = message[:HEADER_LEN], message[HEADER_LEN:]

        mk = self.skipped.get((hdr.dh, hdr.n))
        if mk is not None:
            pt = _open(mk, ct, ad + raw_hdr)  # raises InvalidTag, state untouched
            del self.skipped[(hdr.dh, hdr.n)]
            return pt

        snapshot = self._snapshot()
        try:
            if hdr.dh != self.dhr:
                self._skip(hdr.pn)
                self._dh_ratchet(hdr)
            self._skip(hdr.n)
            self.ckr, mk = kdf_ck(self.ckr)
            self.nr += 1
            return _open(mk, ct, ad + raw_hdr)
        except Exception:
            self._restore(snapshot)
            raise

    # -- internals ------------------------------------------------------------
    def _skip(self, until: int) -> None:
        if self.ckr is None:
            return
        if until - self.nr > MAX_SKIP:
            raise RatchetError("too many skipped messages")
        while self.nr < until:
            self.ckr, mk = kdf_ck(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1
        if len(self.skipped) > MAX_SKIP:
            # drop oldest stored keys to bound memory
            for k in list(self.skipped)[: len(self.skipped) - MAX_SKIP]:
                del self.skipped[k]

    def _dh_ratchet(self, hdr: Header) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr = hdr.dh
        self.rk, self.ckr = kdf_rk(self.rk, p.dh(self.dhs, self.dhr))
        self.dhs = p.x_gen()
        self.rk, self.cks = kdf_rk(self.rk, p.dh(self.dhs, self.dhr))

    def _snapshot(self) -> tuple:
        return (self.dhs, self.dhr, self.rk, self.cks, self.ckr,
                self.ns, self.nr, self.pn, dict(self.skipped))

    def _restore(self, s: tuple) -> None:
        (self.dhs, self.dhr, self.rk, self.cks, self.ckr,
         self.ns, self.nr, self.pn, self.skipped) = s
