"""Serialise client state (identity, prekeys, sessions) to JSON.

If `state.sealer` is set (see keystore.py), the JSON is encrypted with a DEK
wrapped by the TPM / DPAPI before it touches the disk (Improvement 2).
Without a sealer the file holds private keys in plaintext: this is kept only
as the "before" baseline for the red-team comparison.
"""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from messenger.crypto import primitives as p
from messenger.crypto.pqxdh import PrekeyStore, _SignedPrekey
from messenger.crypto.ratchet import RatchetState
from messenger.crypto.session import Session

from .keystore import SealedFile


def _e(b: bytes | None) -> str | None:
    return None if b is None else base64.b64encode(b).decode()


def _d(s: str | None) -> bytes | None:
    return None if s is None else base64.b64decode(s)


def _xpriv(k: X25519PrivateKey) -> str:
    return _e(k.private_bytes_raw())


def _xload(s: str) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(_d(s))


# ---- prekey store -------------------------------------------------------------
def _spk_dump(table: dict, kem: bool) -> dict:
    return {kid.hex(): {"priv": _e(v.priv.private_bytes_raw()), "pub": _e(v.pub),
                        "sig": _e(v.sig), "created_at": v.created_at}
            for kid, v in table.items()}


def _spk_load(d: dict, kem: bool) -> dict:
    out = {}
    for kid, v in d.items():
        raw = _d(v["priv"])
        priv = MLKEM768PrivateKey.from_seed_bytes(raw) if kem else X25519PrivateKey.from_private_bytes(raw)
        out[bytes.fromhex(kid)] = _SignedPrekey(priv, _d(v["pub"]), _d(v["sig"]), v["created_at"])
    return out


def dump_store(s: PrekeyStore) -> dict:
    return {
        "identity": {"dh": _xpriv(s.identity.dh_priv), "sig": _e(s.identity.sig_priv.private_bytes_raw())},
        "signed_prekeys": _spk_dump(s.signed_prekeys, False),
        "current_spk_id": s.current_spk_id.hex(),
        "pq_last_resort": _spk_dump(s.pq_last_resort, True),
        "current_pq_last_resort_id": s.current_pq_last_resort_id.hex(),
        "opks": {kid.hex(): _xpriv(k) for kid, k in s.opks.items()},
        "pq_opks": _spk_dump(s.pq_opks, True),
    }


def load_store(d: dict) -> PrekeyStore:
    ident = p.IdentityKeyPair(_xload(d["identity"]["dh"]),
                              Ed25519PrivateKey.from_private_bytes(_d(d["identity"]["sig"])))
    return PrekeyStore(
        identity=ident,
        signed_prekeys=_spk_load(d["signed_prekeys"], False),
        current_spk_id=bytes.fromhex(d["current_spk_id"]),
        pq_last_resort=_spk_load(d["pq_last_resort"], True),
        current_pq_last_resort_id=bytes.fromhex(d["current_pq_last_resort_id"]),
        opks={bytes.fromhex(k): _xload(v) for k, v in d["opks"].items()},
        pq_opks=_spk_load(d["pq_opks"], True),
    )


# ---- sessions -------------------------------------------------------------------
def dump_session(s: Session) -> dict:
    r = s.ratchet
    return {"ad": _e(s.ad), "degraded_reasons": s.degraded_reasons,
            "dhs": _xpriv(r.dhs), "dhr": _e(r.dhr), "rk": _e(r.rk), "cks": _e(r.cks), "ckr": _e(r.ckr),
            "ns": r.ns, "nr": r.nr, "pn": r.pn,
            "skipped": [[_e(dh), n, _e(mk)] for (dh, n), mk in r.skipped.items()]}


def load_session(d: dict) -> Session:
    r = RatchetState(dhs=_xload(d["dhs"]), dhr=_d(d["dhr"]), rk=_d(d["rk"]), cks=_d(d["cks"]),
                     ckr=_d(d["ckr"]), ns=d["ns"], nr=d["nr"], pn=d["pn"],
                     skipped={(_d(dh), n): _d(mk) for dh, n, mk in d["skipped"]})
    return Session(r, _d(d["ad"]), list(d["degraded_reasons"]))


# ---- whole client state -----------------------------------------------------------
@dataclass
class ClientState:
    user_id: str
    server: str
    token: str | None
    prekeys: PrekeyStore
    sessions: dict[str, Session] = field(default_factory=dict)
    sealer: SealedFile | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {"version": 1, "user_id": self.user_id, "server": self.server, "token": self.token,
                "prekeys": dump_store(self.prekeys),
                "sessions": {peer: dump_session(s) for peer, s in self.sessions.items()}}

    @classmethod
    def from_dict(cls, d: dict) -> "ClientState":
        return cls(d["user_id"], d["server"], d["token"], load_store(d["prekeys"]),
                   {peer: load_session(s) for peer, s in d["sessions"].items()})


def save(state: ClientState, path: str | os.PathLike) -> None:
    path = Path(path)
    data = json.dumps(state.to_dict()).encode()
    if state.sealer is not None:
        data = state.sealer.seal(data)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)  # atomic: never leave a half-written state file


def load(path: str | os.PathLike) -> ClientState:
    raw = Path(path).read_bytes()
    env = json.loads(raw)
    if "backend" in env and "ct" in env:
        sealer, raw = SealedFile.open(raw)
        state = ClientState.from_dict(json.loads(raw))
        state.sealer = sealer
        return state
    return ClientState.from_dict(env)
