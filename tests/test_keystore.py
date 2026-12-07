"""Improvement 2: hardware-bound local key storage."""
import json
import sys

import pytest
from fastapi.testclient import TestClient

from messenger.client import keystore, storage
from messenger.client.client import Client
from messenger.crypto import pqxdh
from messenger.server.app import create_app
from part1_forensics.scan_target import scan

win = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
needs_tpm = pytest.mark.skipif(not keystore.tpm_available(), reason="no TPM on this machine")


def _client(app, user, backend, key_name=None):
    st = storage.ClientState(user, "http://t", None, pqxdh.PrekeyStore.create(n_opks=3, n_pq_opks=1))
    st.sealer = keystore.SealedFile.create(backend, key_name)
    c = Client(st, TestClient(app))
    c.register()
    return c


@pytest.fixture
def tpm_key():
    name = "messenger-pytest-" + __import__("uuid").uuid4().hex[:8]
    yield name
    try:
        keystore.TpmBackend(name).destroy()
    except keystore.KeystoreError:
        pass


def _roundtrip(tmp_path, backend, key_name=None):
    app = create_app()
    alice, bob = _client(app, "alice", backend, key_name), _client(app, "bob", "plain")
    alice.send("bob", "hi")
    bob.poll()
    storage.save(alice.state, tmp_path / "alice.json")
    raw = (tmp_path / "alice.json").read_bytes()
    loaded = storage.load(tmp_path / "alice.json")
    assert loaded.sealer.backend.name == backend
    bob.send("alice", "after reload")
    alice.state = loaded
    assert [r.text for r in alice.poll()] == ["after reload"]
    return raw


def test_plain_backend_roundtrip(tmp_path):
    raw = _roundtrip(tmp_path, "plain")
    assert b"identity" not in raw  # content is still AES-GCM encrypted, only the DEK is exposed


@win
def test_dpapi_backend_roundtrip(tmp_path):
    _roundtrip(tmp_path, "dpapi")


@needs_tpm
def test_tpm_backend_roundtrip(tmp_path, tpm_key):
    raw = _roundtrip(tmp_path, "tpm", tpm_key)
    env = json.loads(raw)
    assert env["backend"] == "tpm" and len(__import__("base64").b64decode(env["wrapped_dek"])) == 256


def test_tampered_state_rejected(tmp_path):
    sf = keystore.SealedFile.create("plain")
    env = json.loads(sf.seal(b'{"x": 1}'))
    env["key_name"] = "other"  # header is bound as AD
    with pytest.raises(keystore.KeystoreError):
        keystore.SealedFile.open(json.dumps(env).encode())
    env = json.loads(sf.seal(b'{"x": 1}'))
    ct = bytearray(__import__("base64").b64decode(env["ct"]))
    ct[0] ^= 1
    env["ct"] = __import__("base64").b64encode(bytes(ct)).decode()
    with pytest.raises(keystore.KeystoreError):
        keystore.SealedFile.open(json.dumps(env).encode())


def test_close_wipes_dek():
    sf = keystore.SealedFile.create("plain")
    sf.close()
    with pytest.raises(keystore.KeystoreError):
        sf.seal(b"x")


@needs_tpm
def test_destroyed_tpm_key_crypto_shreds_state(tmp_path, tpm_key):
    sf = keystore.SealedFile.create("tpm", tpm_key)
    (tmp_path / "s.json").write_bytes(sf.seal(b"{}"))
    keystore.TpmBackend(tpm_key).destroy()
    with pytest.raises(keystore.KeystoreError):
        keystore.SealedFile.open((tmp_path / "s.json").read_bytes())


# ---- red-team preview: what the Part 1 scanner recovers per backend -------------
@win
def test_scanner_results_per_backend(tmp_path):
    backends = ["plain", "dpapi"] + (["tpm"] if keystore.tpm_available() else [])
    name = "messenger-pytest-scan"
    for b in backends:
        sf = keystore.SealedFile.create(b, name if b == "tpm" else None)
        (tmp_path / f"{b}.json").write_bytes(sf.seal(b'{"identity": "secret"}'))
    try:
        rows = {r.location: r for r in scan("ours", tmp_path, try_dpapi=True)}
        assert rows["plain.json"].recovered
        assert rows["dpapi.json"].recovered          # same user on same machine: DPAPI falls
        if "tpm" in backends:
            assert not rows["tpm.json"].recovered    # TPM-wrapped DEK: not recoverable from the file
    finally:
        if "tpm" in backends:
            keystore.TpmBackend(name).destroy()
