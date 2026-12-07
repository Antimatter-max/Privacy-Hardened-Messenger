"""Messenger client logic, independent of the UI.

`http` is any httpx.Client pointed at the server (FastAPI's TestClient in tests).
"""
from __future__ import annotations

import base64
import time
from dataclasses import dataclass

import httpx

from messenger.crypto import pqxdh
from messenger.crypto.session import Session

from .storage import ClientState

OPK_LOW_WATER = 40     # > server's per-target OPK budget burst (30), so refill keeps up
OPK_BATCH = 100
PQ_OPK_LOW_WATER = 40  # PQ one-time prekeys get the same budget, so the same margin
PQ_OPK_BATCH = 50      # 50 x 1184 B ~ 59 KB on the server per device
SPK_MAX_AGE_S = 48 * 3600          # vs ~30 days measured for WhatsApp (Prekey Pogo)
PQ_LAST_RESORT_MAX_AGE_S = 48 * 3600
OLD_SPK_GRACE_S = 7 * 24 * 3600    # keep superseded SPKs for late initial messages
SERVER_SENDER = "_server"


@dataclass
class Received:
    peer: str
    text: str
    new_session: bool
    pfs_warning: str | None


def pfs_warning(reasons: list[str]) -> str | None:
    if not reasons:
        return None
    nice = {pqxdh.NO_ONE_TIME_PREKEY: "no one-time prekey was available (classic forward secrecy "
                                      "for the first messages is reduced)",
            pqxdh.PQ_LAST_RESORT_USED: "the post-quantum last-resort prekey was used (it is shared "
                                       "with other sessions until rotated)"}
    return "[!] Reduced forward secrecy: " + "; ".join(nice.get(r, r) for r in reasons)


class Client:
    def __init__(self, state: ClientState, http: httpx.Client):
        self.state = state
        self.http = http

    # -- helpers ------------------------------------------------------------
    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self.state.token}"}

    def _req(self, method: str, url: str, **kw) -> dict:
        r = self.http.request(method, url, headers=self._auth(), **kw)
        r.raise_for_status()
        return r.json()

    # -- account / keys -------------------------------------------------------
    def register(self) -> None:
        ident = self.state.prekeys.identity
        r = self.http.post("/v1/accounts", json={"user_id": self.state.user_id,
                                                 "ik_dh": _e(ident.dh_pub), "ik_sig": _e(ident.sig_pub)})
        r.raise_for_status()
        self.state.token = r.json()["token"]
        pub = self.state.prekeys.published()
        self._upload(spk=(pub.spk, pub.spk_sig), lr=(pub.pq_last_resort, pub.pq_last_resort_sig),
                     opks=pub.opks, pq_opks=pub.pq_opks)

    def _upload(self, spk=None, lr=None, opks=(), pq_opks=()) -> dict:
        body = {"opks": [{"pk": _e(k), "sig": _e(s)} for k, s in opks],
                "pq_opks": [{"pk": _e(k), "sig": _e(s)} for k, s in pq_opks]}
        if spk:
            body["spk"] = {"pk": _e(spk[0]), "sig": _e(spk[1])}
        if lr:
            body["pq_last_resort"] = {"pk": _e(lr[0]), "sig": _e(lr[1])}
        return self._req("PUT", "/v1/keys", json=body)

    def rotate_signed_prekey(self) -> None:
        st = self.state.prekeys
        st.rotate_signed_prekey()
        spk = st.signed_prekeys[st.current_spk_id]
        self._upload(spk=(spk.pub, spk.sig))

    def rotate_pq_last_resort(self) -> None:
        st = self.state.prekeys
        st.rotate_pq_last_resort()
        lr = st.pq_last_resort[st.current_pq_last_resort_id]
        self._upload(lr=(lr.pub, lr.sig))

    def maintain(self, now: float | None = None) -> list[str]:
        """Periodic key hygiene: refill, age-based rotation, prune old keys.
        Returns the actions taken (for logging / tests)."""
        now = time.time() if now is None else now
        st, done = self.state.prekeys, []
        if now - st.signed_prekeys[st.current_spk_id].created_at > SPK_MAX_AGE_S:
            self.rotate_signed_prekey()
            done.append("rotated_spk")
        if now - st.pq_last_resort[st.current_pq_last_resort_id].created_at > PQ_LAST_RESORT_MAX_AGE_S:
            self.rotate_pq_last_resort()
            done.append("rotated_pq_last_resort")
        before = len(st.signed_prekeys) + len(st.pq_last_resort)
        st.prune_old_signed_prekeys(OLD_SPK_GRACE_S, now=now)
        if len(st.signed_prekeys) + len(st.pq_last_resort) < before:
            done.append("pruned_old_prekeys")
        c = self.refill_prekeys()
        if c.get("refilled"):
            done.append("refilled")
        return done

    def refill_prekeys(self) -> dict:
        """Top up OPKs / PQ OPKs when the server is running low."""
        c = self._req("GET", "/v1/keys/count")
        opks = self.state.prekeys.add_opks(OPK_BATCH) if c["opks"] < OPK_LOW_WATER else []
        pq = self.state.prekeys.add_pq_opks(PQ_OPK_BATCH) if c["pq_opks"] < PQ_OPK_LOW_WATER else []
        if opks or pq:
            c = self._upload(opks=opks, pq_opks=pq)
            c["refilled"] = True
        return c

    # -- messaging --------------------------------------------------------------
    def send(self, peer: str, text: str) -> str | None:
        """Send text; returns a PFS warning string if a new session was degraded."""
        sess = self.state.sessions.get(peer)
        warning = None
        if sess is None:
            b = self._req("GET", f"/v1/keys/{peer}")
            bundle = pqxdh.PrekeyBundle(
                ik_dh=_d(b["ik_dh"]), ik_sig=_d(b["ik_sig"]), spk=_d(b["spk"]), spk_sig=_d(b["spk_sig"]),
                pqpk=_d(b["pqpk"]), pqpk_sig=_d(b["pqpk_sig"]), pq_last_resort=b["pq_last_resort"],
                opk=_d(b["opk"]) if b["opk"] else None,
                opk_sig=_d(b["opk_sig"]) if b.get("opk_sig") else None)
            sess, wire = Session.initiate(self.state.prekeys.identity, bundle, text.encode())
            self.state.sessions[peer] = sess
            kind = "initial"
            warning = pfs_warning(sess.degraded_reasons)
        else:
            wire, kind = sess.encrypt(text.encode()), "msg"
        self._req("POST", "/v1/messages", json={"to": peer, "type": kind, "body": _e(wire)})
        return warning

    def handle(self, env: dict) -> Received | None:
        if env["from"] == SERVER_SENDER:
            if env["type"] == "rotate_spk":
                # someone started a session with us without a one-time prekey
                self.rotate_signed_prekey()
                self.refill_prekeys()
            return None
        peer, body = env["from"], _d(env["body"])
        if env["type"] == "initial":
            # A new initial message replaces any existing session with this peer
            # (covers both sides starting a session at the same time).
            sess, pt = Session.accept(self.state.prekeys, body)
            self.state.sessions[peer] = sess
            return Received(peer, pt.decode(errors="replace"), True, pfs_warning(sess.degraded_reasons))
        sess = self.state.sessions.get(peer)
        if sess is None:
            raise ValueError(f"message from {peer} but no session")
        return Received(peer, sess.decrypt(body).decode(errors="replace"), False, None)

    def poll(self) -> list[Received | Exception]:
        out = []
        for env in self._req("GET", "/v1/messages")["messages"]:
            try:
                r = self.handle(env)
            except Exception as e:  # one bad message must not block the rest
                r = e
            if r is not None:
                out.append(r)
        return out


def _e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _d(s: str) -> bytes:
    return base64.b64decode(s)
