"""Smaller versions of the attack-replay scenarios, so regressions in the
defences show up in CI."""
from attacks import prekey_pogo_sim as sim


def test_depletion_baseline_vs_limited():
    off = sim.depletion(False, attackers=1, requests_per_attacker=120)
    on = sim.depletion(True, attackers=3, requests_per_attacker=40)
    assert off.victim_opks_left == 0 and off.legit_session_degraded
    assert on.opks_taken <= sim.LimitConfig().target_opk_capacity
    assert on.victim_opks_left >= 100 - sim.LimitConfig().target_opk_capacity
    assert on.legit_user_connected  # never a denial of service


def test_single_attacker_does_not_degrade_legit_sessions():
    on = sim.depletion(True, attackers=1, requests_per_attacker=60)
    assert not on.legit_session_degraded


def test_online_leak_removed_by_limiter():
    off = sim.online_leak(False, hours=12, sybils=5)
    on = sim.online_leak(True, hours=12, sybils=5)
    assert off.precision == 1.0 and off.recall == 1.0
    assert on.lift < 1.5  # close to chance


def test_hashed_ids_do_not_leak_age():
    seq, hashed = sim.fingerprint()
    assert seq.rank_correlation_with_age == 1.0 and seq.estimated_keys_generated == seq.true_keys_generated
    assert abs(hashed.rank_correlation_with_age) < 0.5 and hashed.estimated_keys_generated is None
