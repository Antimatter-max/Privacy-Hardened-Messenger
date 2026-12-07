"""Weeks 6-7 benchmarks: what do the security features cost?

  crypto      handshake (classic X3DH-equivalent vs our PQXDH), ratchet,
              primitives - median / p95 ms
  sizes       bundle, initial message, per-message overhead, refill upload,
              server storage per device, client state file
  limiter     cost of the rate-limit check, end-to-end bundle-fetch latency
  keystore    TPM / DPAPI unwrap and state seal times
  sweep       per-target OPK budget vs (a) online-status leak, (b) share of
              legitimate new contacts that get a degraded session

    python -m bench.run_bench --out results/bench [--quick]

Writes results.json, results.md and sweep.png. Record CPU / OS / Python and
the TPM model next to the numbers in the report.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from messenger.client import keystore, storage
from messenger.crypto import pqxdh, ratchet
from messenger.crypto import primitives as p
from messenger.crypto.session import Session

# ---------------------------------------------------------------- helpers ----


def timeit(fn, n: int, setup=None) -> dict:
    xs = []
    for _ in range(n):
        arg = setup() if setup else None
        t = time.perf_counter()
        fn(arg) if setup else fn()
        xs.append((time.perf_counter() - t) * 1000)
    xs.sort()
    return {"median_ms": round(statistics.median(xs), 4), "p95_ms": round(xs[int(0.95 * (n - 1))], 4), "n": n}


def classic_x3dh(identity: p.IdentityKeyPair, bundle: pqxdh.PrekeyBundle) -> bytes:
    """Benchmark-only baseline: same handshake without ML-KEM and with
    unsigned OPKs (what X3DH does)."""
    p.verify(bundle.ik_sig, bundle.spk_sig, pqxdh.LABEL_SPK + bundle.spk)
    ek = p.x_gen()
    dhs = [p.dh(identity.dh_priv, bundle.spk), p.dh(ek, bundle.ik_dh), p.dh(ek, bundle.spk)]
    if bundle.opk:
        dhs.append(p.dh(ek, bundle.opk))
    return p.hkdf(pqxdh.F + b"".join(dhs), 32, b"X3DH", salt=b"\x00" * 32)


# ----------------------------------------------------------------- crypto ----


def bench_crypto(n: int) -> dict:
    alice = p.IdentityKeyPair.generate()
    bob = pqxdh.PrekeyStore.create(n_opks=n + 5, n_pq_opks=n + 5)
    out = {}
    out["x25519_dh"] = timeit(lambda: p.dh(alice.dh_priv, bob.identity.dh_pub), n)
    out["ed25519_verify"] = timeit(lambda: p.verify(alice.sig_pub, p.sign(alice.sig_priv, b"m"), b"m"), n)
    kp = p.kem_gen()
    pk = p.kem_pub(kp)
    out["mlkem768_keygen"] = timeit(p.kem_gen, n)
    out["mlkem768_encap"] = timeit(lambda: p.kem_encap(pk), n)
    ct = p.kem_encap(pk)[1]
    out["mlkem768_decap"] = timeit(lambda: p.kem_decap(kp, ct), n)
    full = bob.make_bundle()           # built once: make_bundle re-signs every OPK
    out["x3dh_initiate_classic"] = timeit(lambda: classic_x3dh(alice, full), n)
    out["pqxdh_initiate"] = timeit(lambda: pqxdh.initiate(alice, full), n)

    lr = bob.make_bundle(use_opk=False, use_pq_opk=False)
    out["pqxdh_respond"] = timeit(lambda hdr: pqxdh.respond(bob, hdr), n,
                                  setup=lambda: pqxdh.initiate(alice, lr)[1])

    # ratchet: same-direction messages and full round trips (DH ratchet step)
    a, init = Session.initiate(alice, bob.make_bundle(), b"hi")
    b, _ = Session.accept(bob, init)
    msg = b"x" * 100
    out["ratchet_encrypt_100B"] = timeit(lambda: a.encrypt(msg), n)

    def rt():
        b.decrypt(a.encrypt(msg))
        a.decrypt(b.encrypt(msg))
    out["ratchet_round_trip_with_dh_steps"] = timeit(rt, n)
    return out


# ------------------------------------------------------------------ sizes ----


def bench_sizes() -> dict:
    alice = p.IdentityKeyPair.generate()
    bob = pqxdh.PrekeyStore.create(n_opks=100, n_pq_opks=50)
    full = bob.make_bundle()
    classic = 32 + 32 + 32 + 64 + 32 + 2 * p.KEY_ID_LEN           # IK dh+sig, SPK+sig, OPK, ids
    _, hdr = pqxdh.initiate(alice, full)
    s, init = Session.initiate(alice, bob.make_bundle(), b"")
    pub = bob.published()
    refill_json = json.dumps({"opks": [{"pk": "A" * 44, "sig": "A" * 88}] * 100,
                              "pq_opks": [{"pk": "A" * 1580, "sig": "A" * 88}] * 50})
    server_storage = (32 + 32 + (32 + 64) + (1184 + 64)
                      + len(pub.opks) * (32 + 64) + len(pub.pq_opks) * (1184 + 64))
    st = storage.ClientState("u", "http://x", "t", bob)
    for i in range(10):
        st.sessions[f"peer{i}"] = s
    state_plain = len(json.dumps(st.to_dict()))
    return {
        "bundle_classic_x3dh_B": classic,
        "bundle_ours_with_opk_B": full.wire_size(),
        "bundle_ours_no_opk_B": bob.make_bundle(use_opk=False).wire_size(),
        "initial_header_classic_B": 64 + 32 + 3 * p.KEY_ID_LEN + 1,
        "initial_header_ours_B": len(hdr.to_bytes()),
        "initial_message_ours_empty_text_B": len(init),
        "per_message_overhead_B": ratchet.HEADER_LEN + 16,
        "refill_upload_json_B": len(refill_json),
        "server_storage_per_device_B": server_storage,
        "client_state_json_B (100 OPK, 50 PQ OPK, 10 sessions)": state_plain,
    }


# ---------------------------------------------------------------- limiter ----


def bench_limiter(n: int) -> dict:
    from fastapi.testclient import TestClient
    from messenger.client.client import Client
    from messenger.server.app import create_app
    from messenger.server.ratelimit import LimitConfig, NoLimit, PrekeyLimiter

    lim = PrekeyLimiter()
    i = iter(range(10 ** 9))
    out = {"limiter_check": timeit(lambda: lim.check(f"r{next(i)}", "victim"), n)}
    big = LimitConfig(requester_capacity=10 ** 9, requester_per_hour=1, target_opk_capacity=10 ** 9)
    for name, limiter in (("off", NoLimit()), ("on", PrekeyLimiter(big))):
        app = create_app(limiter=limiter)
        st = storage.ClientState("victim", "http://b", None, pqxdh.PrekeyStore.create(n_opks=150, n_pq_opks=0))
        Client(st, TestClient(app)).register()
        at = storage.ClientState("atk", "http://b", None, pqxdh.PrekeyStore.create(n_opks=1, n_pq_opks=0))
        c = Client(at, TestClient(app))
        c.register()
        out[f"bundle_fetch_http_limiter_{name}"] = timeit(lambda: c.http.get("/v1/keys/victim", headers=c._auth()), n)
    return out


# --------------------------------------------------------------- keystore ----


def bench_keystore(n: int) -> dict:
    bob = pqxdh.PrekeyStore.create(n_opks=100, n_pq_opks=50)
    payload = json.dumps(storage.ClientState("u", "http://x", "t", bob).to_dict()).encode()
    out = {"state_payload_B": len(payload)}
    sf = keystore.SealedFile.create("plain")
    out["seal_state_aesgcm"] = timeit(lambda: sf.seal(payload), n)
    backends = (["dpapi"] if sys.platform == "win32" else []) + (["tpm"] if keystore.tpm_available() else [])
    for b in backends:
        name = f"messenger-bench-{uuid.uuid4().hex[:8]}" if b == "tpm" else None
        sf = keystore.SealedFile.create(b, name)
        blob = sf.seal(payload)
        try:
            k = min(n, 20) if b == "tpm" else n
            out[f"open_state_{b} (unwrap DEK + decrypt)"] = timeit(lambda: keystore.SealedFile.open(blob), k)
            out[f"wrap_dek_{b}"] = timeit(lambda: sf.backend.wrap(b"\x00" * 32), k)
        finally:
            if b == "tpm":
                sf.backend.destroy()
    return out


# ------------------------------------------------------------------ sweep ----


def legit_degraded_share(per_hour: float, contacts_per_day: int, capacity: float = 30, seed: int = 3) -> float:
    """No attacker: share of a day's new contacts that get no OPK."""
    from attacks.prekey_pogo_sim import SimClock
    from messenger.server.ratelimit import LimitConfig, PrekeyLimiter, Decision
    clk = SimClock()
    lim = PrekeyLimiter(LimitConfig(target_opk_capacity=capacity, target_opk_per_hour=per_hour), clock=clk)
    rng = random.Random(seed)
    times = sorted(rng.uniform(0, 86400) for _ in range(contacts_per_day))
    degraded = 0
    for i, t in enumerate(times):
        clk.t = t
        degraded += lim.check(f"c{i}", "target") is Decision.ALLOW_NO_OPK
    return degraded / contacts_per_day


def bench_sweep(quick: bool) -> dict:
    from attacks.prekey_pogo_sim import online_leak
    from messenger.server.ratelimit import LimitConfig
    rates = [1, 2, 5, 10, 30]
    loads = [10, 50, 200]
    rows = []
    for r in rates:
        cfg = LimitConfig(target_opk_per_hour=r)
        leak = online_leak(True, hours=12 if quick else 24, sybils=10 if quick else 30, cfg=cfg)
        # victim online once a day for an hour: the longest offline gap (~23 h)
        daily = online_leak(True, hours=48, sybils=10 if quick else 30, cfg=cfg,
                            online_windows=((20, 21), (44, 45)))
        rows.append({"target_opk_per_hour": r, "online_leak_lift": leak.lift, "online_leak_recall": leak.recall,
                     "online_leak_lift_daily": daily.lift, "online_leak_recall_daily": daily.recall,
                     **{f"legit_degraded_{L}_per_day": round(legit_degraded_share(r, L), 3) for L in loads}})
    return {"rates": rates, "loads": loads, "rows": rows}


def plot_sweep(sweep: dict, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ink, ink2, grid = "#191919", "#666666", "#e6e6e6"
    series = ["#257de0", "#f47230", "#00b894"]  # categorical slots 1-3, validated
    x = sweep["rates"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 3.8))
    for ax in (ax1, ax2):
        ax.set_facecolor("#ffffff")
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        for sp in ("left", "bottom"):
            ax.spines[sp].set_color(grid)
        ax.tick_params(colors=ink2, labelsize=9)
        ax.grid(axis="y", color=grid, linewidth=0.8)
        ax.set_xscale("log")
        ax.set_xticks(x, [str(v) for v in x])
        ax.minorticks_off()
        ax.set_xlabel("Per-target one-time prekey budget (per hour)", color=ink2, fontsize=9)
        ax.axvline(2, color=ink2, linewidth=1, linestyle=(0, (2, 2)))
    for i, (key, name) in enumerate((("online_leak_lift", "online 3x/day"),
                                     ("online_leak_lift_daily", "online 1x/day"))):
        ys = [r[key] for r in sweep["rows"]]
        ax1.plot(x, ys, color=series[i], linewidth=2, marker="o", markersize=6, label=name)
        ax1.text(x[-1], ys[-1], f"  {name}", color=ink, fontsize=8, va="center", ha="left")
    ax1.legend(frameon=False, fontsize=8, labelcolor=ink2, loc="upper left")
    ax1.set_xlim(right=x[-1] * 4)
    ax1.axhline(1.0, color=ink2, linewidth=1)
    ax1.text(x[0], 1.0, "chance", color=ink2, fontsize=8, va="bottom", ha="left")
    ax1.set_title("Online-status leak (lift over chance)", color=ink, fontsize=10, loc="left")
    ax1.set_ylim(bottom=0)
    for i, L in enumerate(sweep["loads"]):
        ys = [r[f"legit_degraded_{L}_per_day"] * 100 for r in sweep["rows"]]
        ax2.plot(x, ys, color=series[i], linewidth=2, marker="o", markersize=6 + 3 * (len(sweep["loads"]) - 1 - i),
                 label=f"{L} new contacts/day", zorder=3 + i)
    zero = [L for L in sweep["loads"] if all(r[f"legit_degraded_{L}_per_day"] == 0 for r in sweep["rows"])]
    if zero:
        ax2.text(x[0], 3, " and ".join(map(str, zero)) + "/day: 0% at every budget",
                 color=ink, fontsize=8, va="bottom", ha="left")
    ax2.set_title("Legitimate new contacts without an OPK (%)", color=ink, fontsize=10, loc="left")
    ax2.set_ylim(bottom=0)
    ax2.legend(frameon=False, fontsize=8, labelcolor=ink2, loc="upper right")
    ax1.text(2, ax1.get_ylim()[1], " chosen", color=ink2, fontsize=8, va="top")
    ax2.text(2, ax2.get_ylim()[1], " chosen", color=ink2, fontsize=8, va="top")
    fig.tight_layout()
    fig.savefig(path, dpi=160, facecolor="#ffffff")
    plt.close(fig)


# ------------------------------------------------------------------- main ----


def to_markdown(res: dict) -> str:
    out = [f"Environment: {res['env']}", ""]
    for sec in ("crypto", "limiter", "keystore"):
        out += [f"### {sec}", "", "| Operation | median ms | p95 ms | n |", "|---|---|---|---|"]
        for k, v in res[sec].items():
            if isinstance(v, dict):
                out.append(f"| {k} | {v['median_ms']} | {v['p95_ms']} | {v['n']} |")
            else:
                out.append(f"| {k} | {v} B | | |")
        out.append("")
    out += ["### sizes", "", "| Item | Bytes |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in res["sizes"].items()]
    sw = res["sweep"]
    out += ["", "### per-target OPK budget sweep", "",
            "| OPK budget / h | leak lift (online 3x/day) | leak lift (online 1x/day) | "
            + " | ".join(f"degraded @ {L}/day" for L in sw["loads"]) + " |",
            "|---|---|---|" + "---|" * len(sw["loads"])]
    for r in sw["rows"]:
        out.append(f"| {r['target_opk_per_hour']} | {r['online_leak_lift']} | {r['online_leak_lift_daily']} | "
                   + " | ".join(f"{r[f'legit_degraded_{L}_per_day']:.0%}" for L in sw["loads"]) + " |")
    return "\n".join(out)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("results/bench"))
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args(argv)
    n = 50 if a.quick else 300
    res = {"env": f"{platform.processor() or platform.machine()} | {platform.platform()} | Python {platform.python_version()}",
           "crypto": bench_crypto(n), "sizes": bench_sizes(), "limiter": bench_limiter(n),
           "keystore": bench_keystore(min(n, 100)), "sweep": bench_sweep(a.quick)}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    md = to_markdown(res)
    (a.out / "results.md").write_text(md, encoding="utf-8")
    plot_sweep(res["sweep"], a.out / "sweep.png")
    print(md)


if __name__ == "__main__":
    main()
