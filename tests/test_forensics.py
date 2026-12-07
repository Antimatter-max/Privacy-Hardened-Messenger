"""Part 1 tests on synthetic data (real WhatsApp data is only used in the lab)."""
import json
import os
from pathlib import Path

import pytest

from part1_forensics import acquire, hkdf_aescbc as hc
from part1_forensics.extract_web import ProfileError, decrypt_all
from part1_forensics.idb_reader import get_path, to_bytes

PROFILE = {
    "kdf": {"hash": "sha256", "key_length": 16},
    "params": {
        "ikm": {"from": "idb", "db": "model-storage", "store": "user", "field": "keys.ikm", "scope": "global"},
        "info": {"from": "const", "value_hex": "6d7367"},
        "salt": {"from": "missing"},
    },
    "messages": {"db": "model-storage", "store": "message", "iv_field": "iv", "ct_field": "ct",
                 "meta_fields": {"id": "id", "from": "from"}},
}


class FakeSource:
    def __init__(self, data):
        self.data = data

    def records(self, db, store):
        return iter(self.data.get((db, store), []))


@pytest.fixture
def synthetic():
    ikm, salt, info = os.urandom(32), os.urandom(32), b"msg"
    key = hc.derive_key(ikm, salt, info, 16)
    msgs = []
    for i, text in enumerate(["hello", "evidence", "ünïcödé"]):
        iv = os.urandom(16)
        msgs.append({"id": i, "from": "alice", "iv": iv, "ct": hc.cbc_encrypt(key, iv, text.encode())})
    msgs.append({"id": 99, "type": "system"})  # no iv/ct -> skipped
    src = FakeSource({("model-storage", "user"): [{"other": 1}, {"keys": {"ikm": list(ikm)}}],
                      ("model-storage", "message"): msgs})
    return src, salt


def test_cbc_roundtrip_and_wrong_key():
    k, iv = os.urandom(16), os.urandom(16)
    ct = hc.cbc_encrypt(k, iv, b"x" * 33)
    assert hc.cbc_decrypt(k, iv, ct) == b"x" * 33
    with pytest.raises(ValueError):
        hc.cbc_decrypt(os.urandom(16), iv, ct)  # bad padding (overwhelmingly likely)


def test_salt_missing_is_reported_not_crashed(synthetic):
    src, _ = synthetic
    res = decrypt_all(PROFILE, src)
    assert res.params["ikm"] == "found:idb" and res.params["salt"] == "missing"
    assert not res.messages and "salt" in res.errors[0]


def test_decrypt_with_supplied_salt(synthetic):
    src, salt = synthetic
    res = decrypt_all(PROFILE, src, overrides={"salt": salt})
    assert [m["plaintext"] for m in res.messages] == ["hello", "evidence", "ünïcödé"]
    assert res.failed == 0 and res.params["salt"] == "supplied"


def test_wrong_salt_counts_failures(synthetic):
    src, _ = synthetic
    res = decrypt_all(PROFILE, src, overrides={"salt": os.urandom(32)})
    assert res.failed >= 2 and len(res.messages) <= 1  # tiny chance of valid padding by luck


def test_todo_profile_rejected():
    p = json.loads(json.dumps(PROFILE))
    p["messages"]["store"] = "TODO"
    with pytest.raises(ProfileError):
        decrypt_all(p, FakeSource({}))


def test_example_profile_is_all_todo_until_filled():
    p = json.loads(Path("part1_forensics/profiles/whatsapp_web.example.json").read_text())
    with pytest.raises(ProfileError):
        decrypt_all(p, FakeSource({}))


def test_get_path_and_to_bytes():
    rec = {"a": {"b": [{"c": 5}]}}
    assert get_path(rec, "a.b.0.c") == 5 and get_path(rec, "a.x") is None
    assert to_bytes([1, 2]) == b"\x01\x02"
    assert to_bytes({"0": 1, "1": 2}) == b"\x01\x02"
    assert to_bytes("AQI=", "base64") == b"\x01\x02"


def test_acquire_hashes_and_refuses_overwrite(tmp_path):
    prof = tmp_path / "Default"
    d = prof / "Local Storage/leveldb"
    d.mkdir(parents=True)
    (d / "000003.log").write_bytes(b"data")
    m = acquire.acquire(prof, tmp_path / "case", "unit test")
    ls = [i for i in m["items"] if i["target"] == "Local Storage/leveldb"][0]
    assert ls["copy_matches_source"] and not ls["source_changed_during_copy"]
    assert (tmp_path / "case/evidence/Local Storage/leveldb/000003.log").read_bytes() == b"data"
    assert not [i for i in m["items"] if i["target"].startswith("IndexedDB")][0]["present"]
    with pytest.raises(FileExistsError):
        acquire.acquire(prof, tmp_path / "case", "again")
    with pytest.raises(ValueError):
        acquire.acquire(prof, tmp_path / "case2", " ")
