"""Prekey-fetch rate limiting (Improvement 1).

Two token buckets per bundle request:

  * requester bucket (per requesting account, across all targets): bounds how
    fast one account can probe anyone. Empty -> HTTP 429.
  * target OPK budget (per target, across all requesters): bounds how fast a
    target's one-time prekeys (classic and PQ) can be consumed. Empty -> the
    bundle is still served, but WITHOUT one-time prekeys (and the target is
    told to rotate its signed prekey).

Why the target bucket degrades instead of refusing: refusing would hand the
attacker the Prekey Pogo denial-of-service (nobody can start a chat with the
victim). Degrading keeps the victim reachable; the worst an attacker - even
with many Sybil accounts - can cause is sessions without an OPK, which both
sides see flagged (`pfs_degraded`), while the OPK stock drains no faster than
the budget, so normal refill keeps up.
"""
from __future__ import annotations

import enum
import threading
import time
from dataclasses import dataclass
from typing import Callable, Protocol


class Decision(enum.Enum):
    ALLOW = "allow"
    ALLOW_NO_OPK = "allow_no_opk"
    DENY = "deny"


class RateLimiter(Protocol):
    def check(self, requester: str, target: str) -> Decision: ...


class NoLimit:
    """Baseline = WhatsApp behaviour measured in Prekey Pogo (no limit)."""

    def check(self, requester: str, target: str) -> Decision:
        return Decision.ALLOW


@dataclass
class _Bucket:
    tokens: float
    updated: float


class TokenBucket:
    def __init__(self, capacity: float, per_hour: float, clock: Callable[[], float] = time.monotonic):
        self.capacity, self.rate, self.clock = capacity, per_hour / 3600.0, clock
        self._b: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> bool:
        with self._lock:
            now = self.clock()
            b = self._b.get(key)
            if b is None:
                b = self._b[key] = _Bucket(self.capacity, now)
            b.tokens = min(self.capacity, b.tokens + (now - b.updated) * self.rate)
            b.updated = now
            if b.tokens >= 1:
                b.tokens -= 1
                return True
            return False

    def peek(self, key: str) -> float:
        b = self._b.get(key)
        if b is None:
            return self.capacity
        return min(self.capacity, b.tokens + (self.clock() - b.updated) * self.rate)


@dataclass
class LimitConfig:
    requester_capacity: float = 20      # burst of new contacts per account
    requester_per_hour: float = 20
    # Per-target budget for one-time prekeys (classic AND post-quantum).
    # Chosen so that a full day of attack (30 + 24*2 = 78) stays below the
    # client's stock (100): the stock never reaches zero between daily
    # logins, so OPK presence reveals nothing about when the victim was
    # online (see attacks/prekey_pogo_sim.py, scenario online_leak).
    # Cost: a target contacted by >30 new people in a burst, or >~48/day,
    # gets sessions without an OPK - still delivered, and flagged.
    target_opk_capacity: float = 30
    target_opk_per_hour: float = 2


class PrekeyLimiter:
    def __init__(self, cfg: LimitConfig | None = None, clock: Callable[[], float] = time.monotonic):
        self.cfg = cfg = cfg or LimitConfig()
        self.requester = TokenBucket(cfg.requester_capacity, cfg.requester_per_hour, clock)
        self.target = TokenBucket(cfg.target_opk_capacity, cfg.target_opk_per_hour, clock)

    def check(self, requester: str, target: str) -> Decision:
        if not self.requester.take(requester):
            return Decision.DENY
        if not self.target.take(target):
            return Decision.ALLOW_NO_OPK
        return Decision.ALLOW
