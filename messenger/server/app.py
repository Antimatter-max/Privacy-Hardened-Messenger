"""Relay server (FastAPI).

Endpoints (all bytes are base64 in JSON):
  POST /v1/accounts                 register {user_id, ik_dh, ik_sig} -> {token}
  PUT  /v1/keys                     upload signed prekey, PQ last-resort, OPKs, PQ OPKs
  GET  /v1/keys/count               own remaining OPK / PQ OPK counts (for refill)
  GET  /v1/keys/{user_id}           fetch one prekey bundle (rate-limited, see ratelimit.py)
  POST /v1/messages                 send {to, type, body}
  GET  /v1/messages                 drain own queue
  WS   /v1/ws?token=...             push delivery

What the server can see: who sends to whom and when (no sealed sender - out of
scope), never message content or private keys.
"""
from __future__ import annotations

import base64
import os
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from messenger.crypto import pqxdh
from messenger.crypto import primitives as p

from .ratelimit import Decision, NoLimit, PrekeyLimiter, RateLimiter
from .store import Account, ServerStore

MAX_OPKS_PER_UPLOAD = 200
MAX_BODY_B64 = 256 * 1024
SERVER_SENDER = "_server"   # user_ids must start with a letter/digit, so no user can claim this


def b64d(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise HTTPException(400, "bad base64")


def b64e(b: bytes | None) -> str | None:
    return None if b is None else base64.b64encode(b).decode()


class RegisterReq(BaseModel):
    user_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    ik_dh: str
    ik_sig: str


class SignedKey(BaseModel):
    pk: str
    sig: str


class KeysUpload(BaseModel):
    spk: SignedKey | None = None
    pq_last_resort: SignedKey | None = None
    opks: list[SignedKey] = []
    pq_opks: list[SignedKey] = []


class SendReq(BaseModel):
    to: str
    type: str = Field(pattern=r"^(initial|msg)$")
    body: str = Field(max_length=MAX_BODY_B64)


def create_app(limiter: RateLimiter | None = None, store: ServerStore | None = None) -> FastAPI:
    app = FastAPI(title="Hardened messenger relay")
    app.state.store = store or ServerStore()
    app.state.limiter = limiter if limiter is not None else PrekeyLimiter()
    app.state.sockets: dict[str, WebSocket] = {}
    st: ServerStore = app.state.store

    def auth(authorization: str = Header(...)) -> Account:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401)
        acc = st.authenticate(authorization[7:])
        if acc is None:
            raise HTTPException(401)
        return acc

    @app.post("/v1/accounts")
    def register(req: RegisterReq):
        ik_dh, ik_sig = b64d(req.ik_dh), b64d(req.ik_sig)
        if len(ik_dh) != 32 or len(ik_sig) != 32:
            raise HTTPException(400, "bad identity key length")
        try:
            token = st.register(req.user_id, ik_dh, ik_sig)
        except KeyError:
            raise HTTPException(409, "user exists")
        return {"token": token}

    def _check_sig(acc: Account, label: bytes, k: SignedKey, length: int) -> tuple[bytes, bytes]:
        pk, sig = b64d(k.pk), b64d(k.sig)
        if len(pk) != length:
            raise HTTPException(400, "bad key length")
        try:
            p.verify(acc.ik_sig, sig, label + pk)
        except Exception:
            raise HTTPException(400, "bad prekey signature")
        return pk, sig

    @app.put("/v1/keys")
    def upload_keys(req: KeysUpload, acc: Account = Depends(auth)):
        if len(req.opks) + len(req.pq_opks) > MAX_OPKS_PER_UPLOAD:
            raise HTTPException(400, "too many prekeys in one upload")
        # validate everything before changing anything
        spk = _check_sig(acc, pqxdh.LABEL_SPK, req.spk, 32) if req.spk else None
        lr = (_check_sig(acc, pqxdh.LABEL_PQPK, req.pq_last_resort, p.MLKEM768_PK_LEN)
              if req.pq_last_resort else None)
        pq_opks = [_check_sig(acc, pqxdh.LABEL_PQPK, k, p.MLKEM768_PK_LEN) for k in req.pq_opks]
        opks = [_check_sig(acc, pqxdh.LABEL_OPK, k, 32) for k in req.opks]
        with st.lock:
            if spk:
                acc.spk, acc.spk_sig = spk
                acc.spk_uploaded_at = time.time()
                acc.rotate_requested = False
            if lr:
                acc.pq_last_resort, acc.pq_last_resort_sig = lr
            acc.opks.extend(opks)
            acc.pq_opks.extend(pq_opks)
        return {"opks": len(acc.opks), "pq_opks": len(acc.pq_opks)}

    @app.get("/v1/keys/count")
    def key_count(acc: Account = Depends(auth)):
        return {"opks": len(acc.opks), "pq_opks": len(acc.pq_opks), "spk_uploaded_at": acc.spk_uploaded_at}

    @app.get("/v1/keys/{user_id}")
    async def get_bundle(user_id: str, acc: Account = Depends(auth)):
        if user_id not in st.accounts:
            raise HTTPException(404, "no such user")
        decision = app.state.limiter.check(acc.user_id, user_id)
        if decision is Decision.DENY:
            st.stats["bundles_rate_limited"] += 1
            raise HTTPException(429, "prekey fetch rate limit")
        b = st.take_bundle(user_id, withhold_opk=decision is Decision.ALLOW_NO_OPK)
        if b is None:
            raise HTTPException(404, "no keys uploaded")
        if b["opk"] is None:
            await _request_rotation(user_id)
        return {k: (b64e(v) if isinstance(v, (bytes, type(None))) else v) for k, v in b.items()}

    async def _request_rotation(user_id: str) -> None:
        """A session is being created without an OPK: tell the target to rotate
        its signed prekey now (Prekey Pogo countermeasure), once per SPK."""
        target = st.accounts[user_id]
        with st.lock:
            if target.rotate_requested:
                return
            target.rotate_requested = True
        st.stats["rotation_requests"] += 1
        await _deliver(user_id, {"from": SERVER_SENDER, "type": "rotate_spk", "body": "", "ts": time.time()})

    async def _deliver(to: str, env: dict) -> None:
        ws = app.state.sockets.get(to)
        if ws is not None:
            try:
                await ws.send_json(env)
                return
            except Exception:
                app.state.sockets.pop(to, None)
        st.enqueue(to, env)

    @app.post("/v1/messages")
    async def send(req: SendReq, acc: Account = Depends(auth)):
        if req.to not in st.accounts:
            raise HTTPException(404, "no such user")
        b64d(req.body)
        env = {"from": acc.user_id, "type": req.type, "body": req.body, "ts": time.time()}
        await _deliver(req.to, env)
        return {"ok": True}

    @app.get("/v1/messages")
    def fetch(acc: Account = Depends(auth)):
        return {"messages": st.drain(acc.user_id)}

    @app.websocket("/v1/ws")
    async def ws_endpoint(ws: WebSocket, token: str = Query(...)):
        acc = st.authenticate(token)
        if acc is None:
            await ws.close(code=4401)
            return
        await ws.accept()
        app.state.sockets[acc.user_id] = ws
        try:
            for env in st.drain(acc.user_id):  # flush anything queued while offline
                await ws.send_json(env)
            while True:
                await ws.receive_text()  # keep-alive; clients send via POST
        except WebSocketDisconnect:
            pass
        finally:
            if app.state.sockets.get(acc.user_id) is ws:
                del app.state.sockets[acc.user_id]

    return app


def default_limiter() -> RateLimiter:
    """MESSENGER_LIMITER=off reproduces the unprotected baseline for experiments."""
    return NoLimit() if os.environ.get("MESSENGER_LIMITER", "on") == "off" else PrekeyLimiter()


app = create_app(limiter=default_limiter())
