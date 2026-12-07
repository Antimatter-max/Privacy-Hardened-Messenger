"""In-memory server state: accounts, published prekeys, queued messages.

In-memory keeps the prototype simple; everything goes through this class so it
can be swapped for SQLite later without touching the API code.
"""
from __future__ import annotations

import hashlib
import secrets
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class Account:
    user_id: str
    token_hash: bytes
    ik_dh: bytes
    ik_sig: bytes
    spk: bytes | None = None
    spk_sig: bytes | None = None
    pq_last_resort: bytes | None = None
    pq_last_resort_sig: bytes | None = None
    opks: deque[tuple[bytes, bytes]] = field(default_factory=deque)
    pq_opks: deque[tuple[bytes, bytes]] = field(default_factory=deque)
    spk_uploaded_at: float = 0.0
    rotate_requested: bool = False   # a rotate_spk notice is pending


class ServerStore:
    def __init__(self) -> None:
        self.accounts: dict[str, Account] = {}
        self.queues: dict[str, deque[dict]] = defaultdict(deque)
        self.lock = threading.Lock()
        # simple counters used by the week-6 benchmarks / attack sim
        self.stats: dict[str, int] = defaultdict(int)

    @staticmethod
    def _h(token: str) -> bytes:
        return hashlib.sha256(token.encode()).digest()

    def register(self, user_id: str, ik_dh: bytes, ik_sig: bytes) -> str:
        with self.lock:
            if user_id in self.accounts:
                raise KeyError("user exists")
            token = secrets.token_urlsafe(32)
            self.accounts[user_id] = Account(user_id, self._h(token), ik_dh, ik_sig)
            return token

    def authenticate(self, token: str) -> Account | None:
        h = self._h(token)
        for acc in self.accounts.values():
            if secrets.compare_digest(acc.token_hash, h):
                return acc
        return None

    def take_bundle(self, target: str, withhold_opk: bool = False) -> dict | None:
        """Pop one OPK and one PQ OPK (if any, and unless withheld by the rate
        limiter) and return a bundle dict."""
        with self.lock:
            acc = self.accounts.get(target)
            if acc is None or acc.spk is None:
                return None
            opk, opk_sig = acc.opks.popleft() if (acc.opks and not withhold_opk) else (None, None)
            if acc.pq_opks and not withhold_opk:
                pqpk, pqsig = acc.pq_opks.popleft()
                last_resort = False
            else:
                pqpk, pqsig, last_resort = acc.pq_last_resort, acc.pq_last_resort_sig, True
            self.stats["bundles_served"] += 1
            if opk is None:
                self.stats["bundles_without_opk"] += 1
                if withhold_opk:
                    self.stats["opk_withheld_by_limiter"] += 1
            return dict(ik_dh=acc.ik_dh, ik_sig=acc.ik_sig, spk=acc.spk, spk_sig=acc.spk_sig,
                        pqpk=pqpk, pqpk_sig=pqsig, pq_last_resort=last_resort, opk=opk, opk_sig=opk_sig)

    def enqueue(self, to: str, envelope: dict) -> None:
        with self.lock:
            self.queues[to].append(envelope)

    def drain(self, user_id: str) -> list[dict]:
        with self.lock:
            q = self.queues[user_id]
            out = list(q)
            q.clear()
            return out
