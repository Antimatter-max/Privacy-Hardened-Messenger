"""PQXDH-style initial key agreement (X25519 + ML-KEM-768).

Follows the structure of Signal's PQXDH spec (Kret & Schmidt, 2023):

    DH1 = DH(IK_A, SPK_B)      DH2 = DH(EK_A, IK_B)
    DH3 = DH(EK_A, SPK_B)      DH4 = DH(EK_A, OPK_B)   (only if an OPK was served)
    (SS, CT) = ML-KEM.Encaps(PQPK_B)
    SK = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)
    AD = IK_A || IK_B

Differences from Signal, all deliberate and stated in the report:
  * identity = separate X25519 (DH) + Ed25519 (signing) keys instead of XEdDSA;
  * key IDs are hashes of the public key (Improvement 1, anti-fingerprinting);
  * the result carries an explicit `degraded_reasons` list so the UI can show
    a PFS-loss warning (Improvement 1) instead of degrading silently;
  * classic one-time prekeys are SIGNED. In X3DH they are not, so a malicious
    server can substitute an OPK it knows: the session then looks fully
    forward-secret but is not (found while writing formal/pqxdh.spthy; the
    UNSIGNED_OPK variant of the model shows the attack).
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field

from . import primitives as p

PROTOCOL_INFO = b"PQXDH_CURVE25519_SHA-256_ML-KEM-768"
F = b"\xff" * 32  # X3DH/PQXDH domain-separation prefix for Curve25519
SK_LEN = 32

LABEL_SPK = b"SPK"
LABEL_PQPK = b"PQPK"
LABEL_OPK = b"OPK"   # one-time prekeys are signed too (unlike X3DH) - see initiate()

# Reasons an initial session has weaker-than-full forward secrecy.
NO_ONE_TIME_PREKEY = "no_one_time_prekey"          # classic PFS for first messages lost
PQ_LAST_RESORT_USED = "pq_last_resort_prekey_used"  # PQ prekey is reused across sessions


class HandshakeError(Exception):
    pass


# --------------------------------------------------------------------------
# Public data the server stores and hands out
# --------------------------------------------------------------------------
@dataclass
class PrekeyBundle:
    """One bundle served to an initiator."""
    ik_dh: bytes
    ik_sig: bytes
    spk: bytes
    spk_sig: bytes
    pqpk: bytes
    pqpk_sig: bytes
    pq_last_resort: bool
    opk: bytes | None = None
    opk_sig: bytes | None = None

    @property
    def spk_id(self) -> bytes:
        return p.key_id(self.spk)

    @property
    def pqpk_id(self) -> bytes:
        return p.key_id(self.pqpk)

    @property
    def opk_id(self) -> bytes | None:
        return p.key_id(self.opk) if self.opk else None

    def wire_size(self) -> int:
        """Bytes on the wire (used by the bandwidth benchmarks)."""
        n = len(self.ik_dh) + len(self.ik_sig) + len(self.spk) + len(self.spk_sig)
        n += len(self.pqpk) + len(self.pqpk_sig) + 1
        n += 3 * p.KEY_ID_LEN  # spk / pq / opk ids
        if self.opk:
            n += len(self.opk) + len(self.opk_sig or b"")
        return n


@dataclass
class PublishedKeys:
    """Everything a device uploads to the server."""
    ik_dh: bytes
    ik_sig: bytes
    spk: bytes
    spk_sig: bytes
    pq_last_resort: bytes
    pq_last_resort_sig: bytes
    opks: list[tuple[bytes, bytes]]     # (pk, sig)
    pq_opks: list[tuple[bytes, bytes]]  # (pk, sig)


# --------------------------------------------------------------------------
# Responder-side private state
# --------------------------------------------------------------------------
@dataclass
class _SignedPrekey:
    priv: object
    pub: bytes
    sig: bytes
    created_at: float


@dataclass
class PrekeyStore:
    """Private prekey material kept on the responder's device."""
    identity: p.IdentityKeyPair
    signed_prekeys: dict[bytes, _SignedPrekey] = field(default_factory=dict)
    current_spk_id: bytes | None = None
    pq_last_resort: dict[bytes, _SignedPrekey] = field(default_factory=dict)
    current_pq_last_resort_id: bytes | None = None
    opks: dict[bytes, object] = field(default_factory=dict)
    pq_opks: dict[bytes, _SignedPrekey] = field(default_factory=dict)

    @classmethod
    def create(cls, identity: p.IdentityKeyPair | None = None,
               n_opks: int = 100, n_pq_opks: int = 0) -> "PrekeyStore":
        store = cls(identity or p.IdentityKeyPair.generate())
        store.rotate_signed_prekey()
        store.rotate_pq_last_resort()
        store.add_opks(n_opks)
        store.add_pq_opks(n_pq_opks)
        return store

    # -- generation / rotation --------------------------------------------
    def rotate_signed_prekey(self) -> bytes:
        priv = p.x_gen()
        pub = p.x_pub(priv)
        kid = p.key_id(pub)
        sig = p.sign(self.identity.sig_priv, LABEL_SPK + pub)
        self.signed_prekeys[kid] = _SignedPrekey(priv, pub, sig, time.time())
        self.current_spk_id = kid
        return kid

    def rotate_pq_last_resort(self) -> bytes:
        priv = p.kem_gen()
        pub = p.kem_pub(priv)
        kid = p.key_id(pub)
        sig = p.sign(self.identity.sig_priv, LABEL_PQPK + pub)
        self.pq_last_resort[kid] = _SignedPrekey(priv, pub, sig, time.time())
        self.current_pq_last_resort_id = kid
        return kid

    def _sign_opk(self, pub: bytes) -> bytes:
        return p.sign(self.identity.sig_priv, LABEL_OPK + pub)  # Ed25519 is deterministic

    def add_opks(self, n: int) -> list[tuple[bytes, bytes]]:
        out = []
        for _ in range(n):
            priv = p.x_gen()
            pub = p.x_pub(priv)
            self.opks[p.key_id(pub)] = priv
            out.append((pub, self._sign_opk(pub)))
        return out

    def add_pq_opks(self, n: int) -> list[tuple[bytes, bytes]]:
        out = []
        for _ in range(n):
            priv = p.kem_gen()
            pub = p.kem_pub(priv)
            sig = p.sign(self.identity.sig_priv, LABEL_PQPK + pub)
            self.pq_opks[p.key_id(pub)] = _SignedPrekey(priv, pub, sig, time.time())
            out.append((pub, sig))
        return out

    def prune_old_signed_prekeys(self, max_age_s: float, now: float | None = None) -> None:
        """Delete superseded SPKs / PQ last-resort keys older than max_age_s
        (kept for a grace period so in-flight initial messages still work)."""
        now = time.time() if now is None else now
        for table, current in ((self.signed_prekeys, self.current_spk_id),
                               (self.pq_last_resort, self.current_pq_last_resort_id)):
            for kid in [k for k, v in table.items()
                        if k != current and now - v.created_at > max_age_s]:
                del table[kid]

    # -- publishing ---------------------------------------------------------
    def published(self) -> PublishedKeys:
        spk = self.signed_prekeys[self.current_spk_id]
        lr = self.pq_last_resort[self.current_pq_last_resort_id]
        return PublishedKeys(
            ik_dh=self.identity.dh_pub,
            ik_sig=self.identity.sig_pub,
            spk=spk.pub, spk_sig=spk.sig,
            pq_last_resort=lr.pub, pq_last_resort_sig=lr.sig,
            opks=[(p.x_pub(k), self._sign_opk(p.x_pub(k))) for k in self.opks.values()],
            pq_opks=[(v.pub, v.sig) for v in self.pq_opks.values()],
        )

    def make_bundle(self, use_opk: bool = True, use_pq_opk: bool = True) -> PrekeyBundle:
        """Local helper for tests: what an honest server would serve."""
        pub = self.published()
        opk, opk_sig = pub.opks[0] if (use_opk and pub.opks) else (None, None)
        if use_pq_opk and pub.pq_opks:
            pqpk, pqsig = pub.pq_opks[0]
            last_resort = False
        else:
            pqpk, pqsig, last_resort = pub.pq_last_resort, pub.pq_last_resort_sig, True
        return PrekeyBundle(pub.ik_dh, pub.ik_sig, pub.spk, pub.spk_sig,
                            pqpk, pqsig, last_resort, opk, opk_sig)


# --------------------------------------------------------------------------
# Initial message header
# --------------------------------------------------------------------------
_HDR_FIXED = struct.Struct(f"!64s32s{p.KEY_ID_LEN}s{p.KEY_ID_LEN}sB{p.KEY_ID_LEN}s")
_FLAG_OPK = 0x01
_FLAG_PQ_LAST_RESORT = 0x02


@dataclass
class InitialHeader:
    ik_a: bytes          # 64 bytes: X25519 pub || Ed25519 pub
    ek_a: bytes          # 32 bytes
    spk_id: bytes
    pqpk_id: bytes
    pq_ct: bytes         # 1088 bytes
    opk_id: bytes | None
    pq_last_resort: bool

    def to_bytes(self) -> bytes:
        flags = (_FLAG_OPK if self.opk_id else 0) | (_FLAG_PQ_LAST_RESORT if self.pq_last_resort else 0)
        return _HDR_FIXED.pack(self.ik_a, self.ek_a, self.spk_id, self.pqpk_id, flags,
                               self.opk_id or b"\x00" * p.KEY_ID_LEN) + self.pq_ct

    @classmethod
    def from_bytes(cls, data: bytes) -> tuple["InitialHeader", bytes]:
        """Parse a header; return (header, remaining bytes)."""
        end = _HDR_FIXED.size + p.MLKEM768_CT_LEN
        if len(data) < end:
            raise HandshakeError("initial message too short")
        ik, ek, spk_id, pq_id, flags, opk_id = _HDR_FIXED.unpack_from(data)
        hdr = cls(ik, ek, spk_id, pq_id, data[_HDR_FIXED.size:end],
                  opk_id if flags & _FLAG_OPK else None,
                  bool(flags & _FLAG_PQ_LAST_RESORT))
        return hdr, data[end:]


@dataclass
class HandshakeResult:
    sk: bytes
    ad: bytes
    degraded_reasons: list[str]

    @property
    def pfs_degraded(self) -> bool:
        return bool(self.degraded_reasons)


def _kdf(dhs: list[bytes], ss: bytes) -> bytes:
    return p.hkdf(F + b"".join(dhs) + ss, SK_LEN, PROTOCOL_INFO, salt=b"\x00" * 32)


def _reasons(has_opk: bool, pq_last_resort: bool) -> list[str]:
    r = []
    if not has_opk:
        r.append(NO_ONE_TIME_PREKEY)
    if pq_last_resort:
        r.append(PQ_LAST_RESORT_USED)
    return r


# --------------------------------------------------------------------------
# Protocol
# --------------------------------------------------------------------------
def initiate(identity: p.IdentityKeyPair, bundle: PrekeyBundle) -> tuple[HandshakeResult, InitialHeader]:
    """Initiator (Alice) side. Verifies prekey signatures before using them."""
    try:
        p.verify(bundle.ik_sig, bundle.spk_sig, LABEL_SPK + bundle.spk)
        p.verify(bundle.ik_sig, bundle.pqpk_sig, LABEL_PQPK + bundle.pqpk)
        if bundle.opk is not None:
            p.verify(bundle.ik_sig, bundle.opk_sig or b"", LABEL_OPK + bundle.opk)
    except Exception as e:  # InvalidSignature or bad key encoding
        raise HandshakeError("prekey signature check failed") from e

    ek = p.x_gen()
    dhs = [
        p.dh(identity.dh_priv, bundle.spk),
        p.dh(ek, bundle.ik_dh),
        p.dh(ek, bundle.spk),
    ]
    if bundle.opk:
        dhs.append(p.dh(ek, bundle.opk))
    ss, ct = p.kem_encap(bundle.pqpk)

    sk = _kdf(dhs, ss)
    ad = identity.public + bundle.ik_dh + bundle.ik_sig
    header = InitialHeader(identity.public, p.x_pub(ek), bundle.spk_id, bundle.pqpk_id,
                           ct, bundle.opk_id, bundle.pq_last_resort)
    return HandshakeResult(sk, ad, _reasons(bundle.opk is not None, bundle.pq_last_resort)), header


def respond(store: PrekeyStore, header: InitialHeader) -> HandshakeResult:
    """Responder (Bob) side. Does not delete anything; see `consume`. A replayed
    initial message that names an already-consumed OPK is rejected."""
    spk = store.signed_prekeys.get(header.spk_id)
    if spk is None:
        raise HandshakeError("unknown signed prekey")

    if header.pq_last_resort:
        pq = store.pq_last_resort.get(header.pqpk_id)
    else:
        pq = store.pq_opks.get(header.pqpk_id)
    if pq is None:
        raise HandshakeError("unknown or already-used PQ prekey")

    opk_priv = None
    if header.opk_id is not None:
        opk_priv = store.opks.get(header.opk_id)
        if opk_priv is None:
            raise HandshakeError("unknown or already-used one-time prekey")

    ik_a_dh = header.ik_a[:32]
    dhs = [
        p.dh(spk.priv, ik_a_dh),
        p.dh(store.identity.dh_priv, header.ek_a),
        p.dh(spk.priv, header.ek_a),
    ]
    if opk_priv is not None:
        dhs.append(p.dh(opk_priv, header.ek_a))
    ss = p.kem_decap(pq.priv, header.pq_ct)

    sk = _kdf(dhs, ss)
    ad = header.ik_a + store.identity.public
    return HandshakeResult(sk, ad, _reasons(opk_priv is not None, header.pq_last_resort))


def consume(store: PrekeyStore, header: InitialHeader) -> None:
    """Delete the one-time prekeys named in `header`. Call this only after the
    first message has decrypted, so a forged header cannot burn prekeys."""
    if header.opk_id is not None:
        store.opks.pop(header.opk_id, None)
    if not header.pq_last_resort:
        store.pq_opks.pop(header.pqpk_id, None)
