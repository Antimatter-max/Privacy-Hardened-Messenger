from bench import run_bench as rb


def test_sizes_are_consistent():
    s = rb.bench_sizes()
    assert s["bundle_ours_with_opk_B"] - s["bundle_ours_no_opk_B"] == 32 + 64  # OPK + its signature
    assert s["initial_header_ours_B"] - s["initial_header_classic_B"] == 1088   # ML-KEM-768 ciphertext
    assert s["per_message_overhead_B"] == 56


def test_legit_degraded_share():
    assert rb.legit_degraded_share(2, 10) == 0.0
    assert rb.legit_degraded_share(2, 200) > 0.5   # cost for very popular accounts
    assert rb.legit_degraded_share(30, 200) == 0.0
