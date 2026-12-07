import random

import pytest
from cryptography.exceptions import InvalidTag

from messenger.crypto import pqxdh, ratchet
from messenger.crypto import primitives as p
from messenger.crypto.session import Session


@pytest.fixture
def pair():
    alice_id = p.IdentityKeyPair.generate()
    bob_store = pqxdh.PrekeyStore.create(n_opks=2, n_pq_opks=1)
    a, init = Session.initiate(alice_id, bob_store.make_bundle(), b"hello bob")
    b, pt = Session.accept(bob_store, init)
    assert pt == b"hello bob"
    return a, b, bob_store


def test_ping_pong(pair):
    a, b, _ = pair
    for i in range(5):
        assert b.decrypt(a.encrypt(f"a{i}".encode())) == f"a{i}".encode()
        assert a.decrypt(b.encrypt(f"b{i}".encode())) == f"b{i}".encode()


def test_out_of_order_and_across_ratchet_steps(pair):
    a, b, _ = pair
    msgs = [(i, a.encrypt(f"m{i}".encode())) for i in range(10)]
    random.Random(1).shuffle(msgs)
    for i, m in msgs[:5]:
        assert b.decrypt(m) == f"m{i}".encode()
    # Bob replies (new DH step), then delayed old messages still arrive
    assert a.decrypt(b.encrypt(b"reply")) == b"reply"
    late = a.encrypt(b"new chain")
    for i, m in msgs[5:]:
        assert b.decrypt(m) == f"m{i}".encode()
    assert b.decrypt(late) == b"new chain"


def test_replay_rejected(pair):
    a, b, _ = pair
    m = a.encrypt(b"once")
    b.decrypt(m)
    with pytest.raises(InvalidTag):
        b.decrypt(m)


def test_tamper_rejected_and_state_unchanged(pair):
    a, b, _ = pair
    m = bytearray(a.encrypt(b"x"))
    m[-1] ^= 1
    with pytest.raises(InvalidTag):
        b.decrypt(bytes(m))
    m[-1] ^= 1
    assert b.decrypt(bytes(m)) == b"x"  # good copy still decrypts


def test_header_tamper_rejected(pair):
    a, b, _ = pair
    m = bytearray(a.encrypt(b"x"))
    m[36] ^= 1  # message counter n
    with pytest.raises(Exception):
        b.decrypt(bytes(m))


def test_too_many_skipped(pair):
    a, b, _ = pair
    for _ in range(ratchet.MAX_SKIP + 2):
        last = a.encrypt(b"x")
    with pytest.raises(ratchet.RatchetError):
        b.decrypt(last)


def test_forward_secrecy_old_keys_gone(pair):
    """After decrypting, the receiving chain has moved on: the current chain key
    cannot re-derive the previous message key."""
    a, b, _ = pair
    m = a.encrypt(b"secret")
    ck_before = b.ratchet.ckr
    b.decrypt(m)
    assert b.ratchet.ckr != ck_before and not b.ratchet.skipped


def test_post_compromise_recovery(pair):
    """Attacker copies Alice's state; after one round trip with fresh DH keys
    the copied state can no longer decrypt new messages."""
    import copy
    a, b, _ = pair
    stolen = copy.copy(a.ratchet)
    stolen.skipped = dict(a.ratchet.skipped)
    a.decrypt(b.encrypt(b"1"))
    b.decrypt(a.encrypt(b"2"))
    m = b.encrypt(b"after healing")
    with pytest.raises(Exception):
        stolen.decrypt(m, a.ad)
    assert a.decrypt(m) == b"after healing"


def test_forged_initial_message_does_not_burn_prekeys():
    alice_id = p.IdentityKeyPair.generate()
    store = pqxdh.PrekeyStore.create(n_opks=1, n_pq_opks=1)
    _, init = Session.initiate(alice_id, store.make_bundle(), b"hi")
    forged = init[:-1] + bytes([init[-1] ^ 1])
    with pytest.raises(InvalidTag):
        Session.accept(store, forged)
    assert len(store.opks) == 1 and len(store.pq_opks) == 1
    _, pt = Session.accept(store, init)
    assert pt == b"hi" and not store.opks


def test_degraded_session_flag():
    store = pqxdh.PrekeyStore.create(n_opks=0)
    a, init = Session.initiate(p.IdentityKeyPair.generate(), store.make_bundle(), b"hi")
    b, _ = Session.accept(store, init)
    assert a.pfs_degraded and b.pfs_degraded


def test_message_overhead(pair):
    a, _, _ = pair
    assert len(a.encrypt(b"")) == ratchet.HEADER_LEN + 16
