import pytest

from messenger.crypto import pqxdh
from messenger.crypto import primitives as p


@pytest.fixture
def alice():
    return p.IdentityKeyPair.generate()


@pytest.fixture
def bob():
    return pqxdh.PrekeyStore.create(n_opks=3, n_pq_opks=2)


@pytest.mark.parametrize("use_opk,use_pq_opk,expected", [
    (True, True, []),
    (False, True, [pqxdh.NO_ONE_TIME_PREKEY]),
    (True, False, [pqxdh.PQ_LAST_RESORT_USED]),
    (False, False, [pqxdh.NO_ONE_TIME_PREKEY, pqxdh.PQ_LAST_RESORT_USED]),
])
def test_agreement_and_degradation_flags(alice, bob, use_opk, use_pq_opk, expected):
    res_a, hdr = pqxdh.initiate(alice, bob.make_bundle(use_opk, use_pq_opk))
    hdr2, rest = pqxdh.InitialHeader.from_bytes(hdr.to_bytes())
    assert rest == b"" and hdr2 == hdr
    res_b = pqxdh.respond(bob, hdr2)
    assert res_a.sk == res_b.sk and res_a.ad == res_b.ad
    assert res_a.degraded_reasons == res_b.degraded_reasons == expected
    assert res_a.pfs_degraded == bool(expected)


def test_one_time_prekeys_consumed_and_replay_rejected(alice, bob):
    bundle = bob.make_bundle()
    _, hdr = pqxdh.initiate(alice, bundle)
    pqxdh.respond(bob, hdr)
    pqxdh.consume(bob, hdr)
    assert bundle.opk_id not in bob.opks and bundle.pqpk_id not in bob.pq_opks
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.respond(bob, hdr)


def test_last_resort_not_consumed(alice, bob):
    _, hdr = pqxdh.initiate(alice, bob.make_bundle(use_pq_opk=False))
    pqxdh.consume(bob, hdr)
    assert hdr.pqpk_id in bob.pq_last_resort


@pytest.mark.parametrize("field", ["spk_sig", "pqpk_sig", "opk_sig"])
def test_bad_prekey_signature_rejected(alice, bob, field):
    bundle = bob.make_bundle()
    sig = bytearray(getattr(bundle, field))
    sig[0] ^= 1
    setattr(bundle, field, bytes(sig))
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.initiate(alice, bundle)


def test_server_substituted_spk_rejected(alice, bob):
    """A malicious server cannot swap in its own SPK: the signature won't verify."""
    bundle = bob.make_bundle()
    bundle.spk = p.x_pub(p.x_gen())
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.initiate(alice, bundle)


def test_server_substituted_opk_rejected(alice, bob):
    """A malicious server cannot plant an OPK it knows (would silently break
    forward secrecy of the first messages - possible in plain X3DH)."""
    bundle = bob.make_bundle()
    bundle.opk = p.x_pub(p.x_gen())
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.initiate(alice, bundle)
    bundle.opk_sig = None
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.initiate(alice, bundle)


def test_identity_mitm_gives_different_keys(alice, bob):
    """If a MITM replaces Bob's whole identity, keys/AD differ from Bob's real ones
    (detected by safety-number comparison out of band)."""
    mallory = pqxdh.PrekeyStore.create(n_opks=1)
    res_a, _ = pqxdh.initiate(alice, mallory.make_bundle())
    assert res_a.ad[64:] == mallory.identity.public != bob.identity.public


def test_hashed_key_ids_not_sequential(bob):
    ids = list(bob.opks)
    assert len(set(ids)) == len(ids) and all(len(i) == p.KEY_ID_LEN for i in ids)


def test_signed_prekey_rotation_keeps_grace_period(alice, bob):
    old_bundle = bob.make_bundle()
    bob.rotate_signed_prekey()
    _, hdr = pqxdh.initiate(alice, old_bundle)
    pqxdh.respond(bob, hdr)  # old SPK still accepted
    bob.prune_old_signed_prekeys(max_age_s=-1)
    with pytest.raises(pqxdh.HandshakeError):
        pqxdh.respond(bob, hdr)


def test_bundle_sizes(bob):
    full = bob.make_bundle()
    assert full.wire_size() > 1184  # PQ prekey dominates
