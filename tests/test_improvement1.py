"""Improvement 1: prekey-exhaustion resistance (vs Prekey Pogo)."""
import pytest
from fastapi.testclient import TestClient

from messenger.client import storage
from messenger.client.client import Client, OLD_SPK_GRACE_S, SPK_MAX_AGE_S
from messenger.crypto import pqxdh
from messenger.crypto import primitives as p
from messenger.server.app import create_app
from messenger.server.ratelimit import Decision, LimitConfig, NoLimit, PrekeyLimiter, TokenBucket


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def make_client(app, user, n_opks=100, n_pq=10) -> Client:
    state = storage.ClientState(user, "http://test", None, pqxdh.PrekeyStore.create(n_opks=n_opks, n_pq_opks=n_pq))
    c = Client(state, TestClient(app))
    c.register()
    return c


def drain(app, attacker, victim, n):
    codes = []
    for _ in range(n):
        codes.append(attacker.http.get(f"/v1/keys/{victim}", headers=attacker._auth()).status_code)
    return codes


# ---- token bucket ---------------------------------------------------------------
def test_token_bucket_refills_over_time():
    clk = Clock()
    b = TokenBucket(capacity=2, per_hour=3600, clock=clk)  # 1 token / s
    assert b.take("k") and b.take("k") and not b.take("k")
    clk.t += 1
    assert b.take("k") and not b.take("k")
    clk.t += 100
    assert b.peek("k") == 2  # capped at capacity


def test_limiter_decisions():
    clk = Clock()
    lim = PrekeyLimiter(LimitConfig(requester_capacity=3, requester_per_hour=1,
                                    target_opk_capacity=2, target_opk_per_hour=1), clock=clk)
    assert [lim.check("m", "v") for _ in range(4)] == [
        Decision.ALLOW, Decision.ALLOW, Decision.ALLOW_NO_OPK, Decision.DENY]
    # a different (Sybil) requester is not denied, but still cannot get OPKs
    assert lim.check("m2", "v") is Decision.ALLOW_NO_OPK


# ---- attack replay: limiter off vs on -------------------------------------------
@pytest.mark.parametrize("limited", [False, True])
def test_prekey_pogo_drain(limited):
    app = create_app(limiter=PrekeyLimiter() if limited else NoLimit())
    victim = make_client(app, "victim", n_opks=100)
    attacker = make_client(app, "mallory")
    codes = drain(app, attacker, "victim", 150)
    left = len(app.state.store.accounts["victim"].opks)
    if not limited:
        assert left == 0 and codes.count(200) == 150          # fully drained (WhatsApp-like)
    else:
        assert left == 100 - LimitConfig.requester_capacity  # only one burst got through
        assert codes.count(429) == 150 - LimitConfig.requester_capacity


def test_sybil_attack_cannot_drain_or_dos():
    """Many attacker accounts: OPK loss is capped by the per-target budget and
    the victim stays reachable (no DoS)."""
    app = create_app(limiter=PrekeyLimiter())
    make_client(app, "victim", n_opks=100)
    for i in range(10):
        drain(app, make_client(app, f"sybil{i}", n_opks=1, n_pq=0), "victim", 20)
    assert len(app.state.store.accounts["victim"].opks) == 100 - LimitConfig.target_opk_capacity
    alice = make_client(app, "alice")
    w = alice.send("victim", "can I still reach you?")    # served (without OPK), not refused
    assert w and "Reduced forward secrecy" in w


def test_rotation_requested_once_and_performed():
    app = create_app(limiter=NoLimit())
    victim = make_client(app, "victim", n_opks=1)
    attacker = make_client(app, "mallory")
    drain(app, attacker, "victim", 3)                       # 1 with OPK, 2 without
    assert app.state.store.stats["rotation_requests"] == 1  # deduplicated
    old_spk = victim.state.prekeys.current_spk_id
    assert victim.poll() == []                              # control message, no chat output
    assert victim.state.prekeys.current_spk_id != old_spk
    acc = app.state.store.accounts["victim"]
    assert p.key_id(acc.spk) == victim.state.prekeys.current_spk_id
    assert not acc.rotate_requested and len(acc.opks) >= 100  # refilled too


def test_session_started_on_old_spk_still_works_after_rotation():
    app = create_app(limiter=NoLimit())
    bob = make_client(app, "bob", n_opks=0)
    alice = make_client(app, "alice")
    alice.send("bob", "sent before Bob rotated")   # triggers rotate_spk for bob
    out = bob.poll()                               # rotation handled first, then message
    assert [r.text for r in out] == ["sent before Bob rotated"]


def test_age_based_rotation_and_prune():
    app = create_app(limiter=NoLimit())
    c = make_client(app, "alice")
    t0 = c.state.prekeys.signed_prekeys[c.state.prekeys.current_spk_id].created_at
    assert "rotated_spk" not in c.maintain(now=t0 + 3600)
    acts = c.maintain(now=t0 + SPK_MAX_AGE_S + 1)
    assert {"rotated_spk", "rotated_pq_last_resort"} <= set(acts)
    assert len(c.state.prekeys.signed_prekeys) == 2          # old kept for grace period
    acts = c.maintain(now=t0 + SPK_MAX_AGE_S + OLD_SPK_GRACE_S + 10)
    assert "pruned_old_prekeys" in acts


def test_upload_is_validated_even_for_rotation():
    """Rotation uploads still go through signature checks (no unsigned SPK)."""
    app = create_app(limiter=NoLimit())
    c = make_client(app, "alice")
    c.rotate_signed_prekey()
    acc = app.state.store.accounts["alice"]
    p.verify(acc.ik_sig, acc.spk_sig, pqxdh.LABEL_SPK + acc.spk)


def test_server_sender_name_cannot_be_registered():
    app = create_app()
    r = TestClient(app).post("/v1/accounts", json={"user_id": "_server", "ik_dh": "A" * 44, "ik_sig": "A" * 44})
    assert r.status_code == 422
