"""Prekey Pogo (Gegenhuber et al., WOOT 2025) replayed against OUR server only.

Never point this at WhatsApp or any server you do not run.

Scenarios (each run with the limiter off = WhatsApp-like baseline, and on):
  depletion    one attacker account, then N Sybil accounts, hammer a victim:
               OPKs left, requests refused, can a legit user still connect?
  online_leak  victim is online only in some windows and refills prekeys then;
               attacker drains and probes to infer when the victim was online.
  fingerprint  can key IDs reveal how many keys a device has generated
               (device age / chattiness)? hashed IDs vs WhatsApp-style counters.

    python -m attacks.prekey_pogo_sim all --out results/pogo
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
from dataclasses import asdict, dataclass
from pathlib import Path

from fastapi.testclient import TestClient

from messenger.client import storage
from messenger.client.client import Client
from messenger.crypto import pqxdh
from messenger.crypto import primitives as p
from messenger.server.app import create_app
from messenger.server.ratelimit import LimitConfig, NoLimit, PrekeyLimiter


class SimClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _server(limited: bool, clock: SimClock, cfg: LimitConfig | None = None):
    return create_app(limiter=PrekeyLimiter(cfg, clock=clock) if limited else NoLimit())


def _client(app, user, n_opks=100, n_pq=50) -> Client:
    st = storage.ClientState(user, "http://sim", None, pqxdh.PrekeyStore.create(n_opks=n_opks, n_pq_opks=n_pq))
    c = Client(st, TestClient(app))
    c.register()
    return c


def _fetch(c: Client, victim: str) -> tuple[int, bool]:
    r = c.http.get(f"/v1/keys/{victim}", headers=c._auth())
    return r.status_code, (r.status_code == 200 and r.json()["opk"] is not None)


# --------------------------------------------------------------------------
# Scenario 1: depletion / DoS
# --------------------------------------------------------------------------
@dataclass
class DepletionResult:
    limited: bool
    attackers: int
    requests: int
    served: int
    refused_429: int
    opks_taken: int
    victim_opks_left: int
    legit_user_connected: bool
    legit_session_degraded: bool


def depletion(limited: bool, attackers: int = 1, requests_per_attacker: int = 150,
              victim_opks: int = 100) -> DepletionResult:
    clock = SimClock()
    app = _server(limited, clock)
    _client(app, "victim", n_opks=victim_opks)
    bots = [_client(app, f"atk{i}", n_opks=1, n_pq=0) for i in range(attackers)]
    served = refused = taken = 0
    for _ in range(requests_per_attacker):
        for b in bots:
            code, had_opk = _fetch(b, "victim")
            served += code == 200
            refused += code == 429
            taken += had_opk
    alice = _client(app, "alice")
    try:
        warning = alice.send("victim", "hello")
        ok = True
    except Exception:
        warning, ok = None, False
    return DepletionResult(limited, attackers, attackers * requests_per_attacker, served, refused, taken,
                           len(app.state.store.accounts["victim"].opks), ok, bool(warning))


# --------------------------------------------------------------------------
# Scenario 2: online-status inference via prekey refill
# --------------------------------------------------------------------------
@dataclass
class OnlineLeakResult:
    limited: bool
    probes: int
    actual_online_probes: int
    predicted_online_probes: int
    true_pos: int
    false_pos: int
    precision: float
    recall: float
    base_rate: float        # precision of guessing "online" every time
    lift: float             # precision / base_rate; 1.0 = no information
    attacker_requests: int


def online_leak(limited: bool, hours: int = 24, probe_minutes: int = 15, sybils: int = 50,
                online_windows=((8, 9), (13, 14), (20, 22)), seed: int = 1,
                cfg: LimitConfig | None = None) -> OnlineLeakResult:
    """Attacker wants to know if the victim came online since the last probe.
    Strategy: keep the victim's OPK stock at zero; an OPK appearing again means
    the victim was online and refilled."""
    rng = random.Random(seed)
    clock = SimClock()
    app = _server(limited, clock, cfg)
    victim = _client(app, "victim")
    bots = [_client(app, f"syb{i}", n_opks=1, n_pq=0) for i in range(sybils)]
    step = probe_minutes * 60
    tp = fp = actual = predicted = reqs = 0
    probes = hours * 3600 // step
    for k in range(probes):
        start, end = k * step, (k + 1) * step
        was_online = any(a * 3600 < end and start < b * 3600 for a, b in online_windows)
        clock.t = end
        if was_online:
            victim.poll()        # handles rotate_spk notices
            victim.maintain(now=clock.t)  # refills if low
        # probe: does the server have OPKs now? then drain them (up to a cap)
        first = None
        for _ in range(300):
            code, had = _fetch(rng.choice(bots), "victim")
            reqs += 1
            if code != 200:
                continue
            if first is None:
                first = had
            if not had:
                break
        guess = bool(first)
        if k == 0:
            continue  # first probe only establishes the drained state
        actual += was_online
        predicted += guess
        tp += guess and was_online
        fp += guess and not was_online
    prec = tp / predicted if predicted else 0.0
    rec = tp / actual if actual else 0.0
    base = actual / (probes - 1)
    return OnlineLeakResult(limited, probes - 1, actual, predicted, tp, fp, round(prec, 3), round(rec, 3),
                            round(base, 3), round(prec / base, 2) if base else 0.0, reqs)


# --------------------------------------------------------------------------
# Scenario 3: fingerprinting via key IDs
# --------------------------------------------------------------------------
@dataclass
class FingerprintResult:
    scheme: str
    observed: int
    rank_correlation_with_age: float
    estimated_keys_generated: float | None
    true_keys_generated: int


def _spearman(xs: list[float], ys: list[float]) -> float:
    def ranks(v):
        order = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v)
        for rank, i in enumerate(order):
            r[i] = rank
        return r
    rx, ry = ranks(xs), ranks(ys)
    return round(statistics.correlation(rx, ry), 3)


def fingerprint(true_generated: int = 730, observed: int = 30, seed: int = 2) -> list[FingerprintResult]:
    """A device that generated `true_generated` keys so far (e.g. ~2/day for a
    year). The attacker sees the IDs of the last `observed` OPKs it fetched."""
    rng = random.Random(seed)
    order = list(range(true_generated - observed, true_generated))
    # WhatsApp-style: IDs are a counter -> the max ID reveals keys generated so far
    seq_ids = [i + 1 for i in order]
    # ours: ID = H(pubkey)
    hashed = [int.from_bytes(p.key_id(rng.randbytes(32)), "big") for _ in order]
    return [
        FingerprintResult("sequential (WhatsApp-like)", observed, _spearman(seq_ids, order),
                          float(max(seq_ids)), true_generated),
        FingerprintResult("hashed (ours)", observed, _spearman(hashed, order), None, true_generated),
    ]


# --------------------------------------------------------------------------
def run_all(quick: bool = False) -> dict:
    n = 40 if quick else 150
    res = {
        "depletion": [asdict(depletion(lim, a, n)) for lim in (False, True) for a in ((1, 10) if not quick else (1, 3))],
        "online_leak": [asdict(online_leak(lim, hours=12 if quick else 24, sybils=10 if quick else 50))
                        for lim in (False, True)],
        "fingerprint": [asdict(r) for r in fingerprint()],
        "limiter_config": asdict(LimitConfig()),
    }
    return res


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", choices=["all"])
    ap.add_argument("--out", type=Path, default=Path("results/pogo"))
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args(argv)
    res = run_all(a.quick)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "results.json").write_text(json.dumps(res, indent=2))
    print("== depletion ==")
    for r in res["depletion"]:
        print(f"  limiter={'on ' if r['limited'] else 'off'} attackers={r['attackers']:2}  "
              f"OPKs taken={r['opks_taken']:3}  left={r['victim_opks_left']:3}  429s={r['refused_429']:4}  "
              f"legit connects={r['legit_user_connected']}  degraded={r['legit_session_degraded']}")
    print("== online-status leak ==")
    for r in res["online_leak"]:
        print(f"  limiter={'on ' if r['limited'] else 'off'}  precision={r['precision']:.2f} (chance {r['base_rate']:.2f}, "
              f"lift {r['lift']:.2f})  recall={r['recall']:.2f}  "
              f"(online probes {r['actual_online_probes']}/{r['probes']}, requests {r['attacker_requests']})")
    print("== key-ID fingerprinting ==")
    for r in res["fingerprint"]:
        print(f"  {r['scheme']:28} rank-corr={r['rank_correlation_with_age']:+.2f}  "
              f"estimated keys generated={r['estimated_keys_generated']} (true {r['true_keys_generated']})")
    print(f"-> {a.out / 'results.json'}")


if __name__ == "__main__":
    main()
