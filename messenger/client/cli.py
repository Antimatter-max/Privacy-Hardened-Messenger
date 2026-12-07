"""Command-line client.

    python -m messenger.client.cli -p alice.json init --user alice --server http://127.0.0.1:8000
    python -m messenger.client.cli -p alice.json send bob "hi"
    python -m messenger.client.cli -p alice.json inbox
    python -m messenger.client.cli -p alice.json chat bob      # interactive, push delivery

Start the server with:  python -m uvicorn messenger.server.app:app
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path

import httpx
from websockets.sync.client import connect

from messenger.crypto.pqxdh import PrekeyStore

from . import keystore, storage
from .client import Client


def _open(profile: Path) -> Client:
    state = storage.load(profile)
    return Client(state, httpx.Client(base_url=state.server, timeout=10))


def _print(r) -> None:
    if isinstance(r, Exception):
        print(f"[error] could not decrypt a message: {r!r}")
        return
    if r.pfs_warning:
        print(r.pfs_warning)
    print(f"{r.peer}: {r.text}")


def cmd_init(a) -> None:
    if a.profile.exists():
        sys.exit(f"{a.profile} already exists")
    backend = keystore.best_backend() if a.keystore == "auto" else a.keystore
    state = storage.ClientState(a.user, a.server, None, PrekeyStore.create(n_opks=100, n_pq_opks=50))
    state.sealer = keystore.SealedFile.create(backend, f"messenger-{a.user}-{os.urandom(4).hex()}")
    c = Client(state, httpx.Client(base_url=a.server, timeout=10))
    c.register()
    storage.save(state, a.profile)
    note = {"tpm": "keys sealed by this machine's TPM",
            "dpapi": "keys protected by Windows DPAPI (no TPM found - weaker)",
            "plain": "WARNING: keys stored UNPROTECTED"}[backend]
    print(f"registered {a.user} at {a.server}; state in {a.profile} ({note})")


def cmd_send(a) -> None:
    c = _open(a.profile)
    w = c.send(a.peer, a.text)
    storage.save(c.state, a.profile)
    if w:
        print(w)
    print("sent")


def cmd_inbox(a) -> None:
    c = _open(a.profile)
    msgs = c.poll()
    for action in c.maintain():
        print(f"[keys] {action}")
    storage.save(c.state, a.profile)
    for r in msgs:
        _print(r)
    if not msgs:
        print("(no messages)")


def cmd_chat(a) -> None:
    c = _open(a.profile)
    lock = threading.Lock()
    with lock:
        for r in c.poll():
            _print(r)
        c.maintain()
        storage.save(c.state, a.profile)
    ws_url = c.state.server.replace("http", "ws", 1) + f"/v1/ws?token={c.state.token}"

    def receiver(ws):
        for raw in ws:
            env = json.loads(raw)
            with lock:
                try:
                    r = c.handle(env)
                except Exception as e:
                    r = e
                c.maintain()
                storage.save(c.state, a.profile)
            if r is not None:
                _print(r)

    with connect(ws_url) as ws:
        threading.Thread(target=receiver, args=(ws,), daemon=True).start()
        print(f"chatting with {a.peer}; Ctrl+C or empty line to quit")
        try:
            for line in sys.stdin:
                line = line.rstrip("\n")
                if not line:
                    break
                with lock:
                    w = c.send(a.peer, line)
                    storage.save(c.state, a.profile)
                if w:
                    print(w)
        except KeyboardInterrupt:
            pass


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="messenger")
    ap.add_argument("-p", "--profile", type=Path, required=True, help="client state file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init"); s.add_argument("--user", required=True)
    s.add_argument("--keystore", choices=["auto", "tpm", "dpapi", "plain"], default="auto")
    s.add_argument("--server", default="http://127.0.0.1:8000"); s.set_defaults(fn=cmd_init)
    s = sub.add_parser("send"); s.add_argument("peer"); s.add_argument("text"); s.set_defaults(fn=cmd_send)
    s = sub.add_parser("inbox"); s.set_defaults(fn=cmd_inbox)
    s = sub.add_parser("chat"); s.add_argument("peer"); s.set_defaults(fn=cmd_chat)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
