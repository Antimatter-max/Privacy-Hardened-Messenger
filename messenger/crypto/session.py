"""Ties PQXDH and the Double Ratchet together into a two-party session.

Initial message on the wire = PQXDH InitialHeader || first ratchet message.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import pqxdh
from . import primitives as p
from .ratchet import RatchetState


@dataclass
class Session:
    ratchet: RatchetState
    ad: bytes
    degraded_reasons: list[str] = field(default_factory=list)

    @property
    def pfs_degraded(self) -> bool:
        """True if the first messages lacked full forward secrecy. The client
        UI must show a warning to the user when this is set (Improvement 1)."""
        return bool(self.degraded_reasons)

    # -- setup ----------------------------------------------------------------
    @classmethod
    def initiate(cls, identity: p.IdentityKeyPair, bundle: pqxdh.PrekeyBundle,
                 first_plaintext: bytes) -> tuple["Session", bytes]:
        res, header = pqxdh.initiate(identity, bundle)
        s = cls(RatchetState.init_initiator(res.sk, bundle.spk), res.ad, res.degraded_reasons)
        return s, header.to_bytes() + s.ratchet.encrypt(first_plaintext, s.ad)

    @classmethod
    def accept(cls, store: pqxdh.PrekeyStore, initial_message: bytes) -> tuple["Session", bytes]:
        header, rest = pqxdh.InitialHeader.from_bytes(initial_message)
        res = pqxdh.respond(store, header)
        spk = store.signed_prekeys[header.spk_id]
        s = cls(RatchetState.init_responder(res.sk, spk.priv), res.ad, res.degraded_reasons)
        plaintext = s.ratchet.decrypt(rest, s.ad)  # raises if forged
        pqxdh.consume(store, header)
        return s, plaintext

    # -- messaging --------------------------------------------------------------
    def encrypt(self, plaintext: bytes) -> bytes:
        return self.ratchet.encrypt(plaintext, self.ad)

    def decrypt(self, message: bytes) -> bytes:
        return self.ratchet.decrypt(message, self.ad)
