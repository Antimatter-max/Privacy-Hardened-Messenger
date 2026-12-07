"""End-to-end tests: real server app + real client logic, in-process."""
import base64

import pytest
from fastapi.testclient import TestClient

from messenger.client import storage
from messenger.client.client import Client
from messenger.crypto import pqxdh
from messenger.crypto import primitives as p
from messenger.server.app import create_app
from messenger.server.ratelimit import NoLimit


@pytest.fixture
def app():
    return create_app()


def make_client(app, user, n_opks=5, n_pq=2) -> Client:
    state = storage.ClientState(user, "http://test", None, pqxdh.PrekeyStore.create(n_opks=n_opks, n_pq_opks=n_pq))
    c = Client(state, TestClient(app))
    c.register()
    return c


def test_full_conversation(app):
    alice, bob = make_client(app, "alice"), make_client(app, "bob")
    assert alice.send("bob", "hi bob") is None  # full PFS, no warning
    [r] = bob.poll()
    assert (r.peer, r.text, r.new_session, r.pfs_warning) == ("alice", "hi bob", True, None)
    bob.send("alice", "hi alice")
    alice.send("bob", "how are you")
    assert [x.text for x in alice.poll()] == ["hi alice"]
    assert [x.text for x in bob.poll()] == ["how are you"]


def test_server_never_sees_plaintext(app):
    alice, bob = make_client(app, "alice"), make_client(app, "bob")
    alice.send("bob", "top secret plan")
    q = app.state.store.queues["bob"]
    assert b"top secret plan" not in base64.b64decode(q[0]["body"])


def test_prekey_depletion_triggers_warning_and_refill():
    """Baseline behaviour with NO rate limit (what Prekey Pogo exploits):
    draining OPKs makes the next session degraded, and the client warns."""
    app = create_app(limiter=NoLimit())
    bob = make_client(app, "bob", n_opks=2, n_pq=1)
    mallory = make_client(app, "mallory")
    for _ in range(3):
        mallory._req("GET", "/v1/keys/bob")
    alice = make_client(app, "alice")
    w = alice.send("bob", "hi")
    assert w and "Reduced forward secrecy" in w
    [r] = bob.poll()
    assert r.pfs_warning  # both sides are warned
    assert app.state.store.stats["bundles_without_opk"] >= 1
    counts = bob.refill_prekeys()
    assert counts["opks"] >= 100 and counts["pq_opks"] >= 50


def test_upload_rejects_bad_signature(app):
    c = make_client(app, "alice")
    other = p.sig_gen()
    pk = p.x_pub(p.x_gen())
    bad = {"spk": {"pk": base64.b64encode(pk).decode(),
                   "sig": base64.b64encode(p.sign(other, pqxdh.LABEL_SPK + pk)).decode()}}
    r = c.http.put("/v1/keys", json=bad, headers=c._auth())
    assert r.status_code == 400


def test_auth_required(app):
    t = TestClient(app)
    assert t.get("/v1/messages").status_code == 422  # missing header
    assert t.get("/v1/messages", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_duplicate_user_rejected(app):
    make_client(app, "alice")
    with pytest.raises(Exception):
        make_client(app, "alice")


def test_websocket_push(app):
    alice, bob = make_client(app, "alice"), make_client(app, "bob")
    with TestClient(app).websocket_connect(f"/v1/ws?token={bob.state.token}") as ws:
        alice.send("bob", "pushed")
        r = bob.handle(ws.receive_json())
        assert r.text == "pushed"


def test_state_save_load_roundtrip(app, tmp_path):
    alice, bob = make_client(app, "alice"), make_client(app, "bob")
    alice.send("bob", "1")
    bob.poll()
    for c in (alice, bob):
        storage.save(c.state, tmp_path / f"{c.state.user_id}.json")
        c.state = storage.load(tmp_path / f"{c.state.user_id}.json")
    bob.send("alice", "2")
    assert [x.text for x in alice.poll()] == ["2"]
    alice.send("bob", "3")
    assert [x.text for x in bob.poll()] == ["3"]


def test_bad_message_does_not_block_queue(app):
    alice, bob = make_client(app, "alice"), make_client(app, "bob")
    alice.send("bob", "good1")
    bob.poll()
    app.state.store.enqueue("bob", {"from": "alice", "type": "msg",
                                    "body": base64.b64encode(b"\x00" * 80).decode()})
    alice.send("bob", "good2")
    out = bob.poll()
    assert isinstance(out[0], Exception) and out[1].text == "good2"
