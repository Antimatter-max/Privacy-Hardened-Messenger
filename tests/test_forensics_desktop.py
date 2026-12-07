import base64
import json
import os
import sys

import pytest
from fastapi.testclient import TestClient

from messenger.client import storage
from messenger.client.client import Client
from messenger.crypto import pqxdh
from messenger.server.app import create_app
from part1_forensics import desktop, keychain
from part1_forensics.scan_target import scan

win = pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")


def fake_package(tmp_path):
    pkg = tmp_path / "5319275A.WhatsAppDesktop_x"
    prof = pkg / "LocalState/EBWebView/Default"
    (prof / "IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb").mkdir(parents=True)
    (prof / "IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb/000003.log").write_bytes(b"x")
    (prof / "IndexedDB/https_other.com_0.indexeddb.leveldb").mkdir()
    (prof / "Local Storage/leveldb").mkdir(parents=True)
    (prof / "Local Storage/leveldb/000005.ldb").write_bytes(b"y")
    (pkg / "LocalState/legacy.db").write_bytes(os.urandom(4096))
    (pkg / "LocalState/plain.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
    return pkg, prof


def test_desktop_finds_webview_profile_and_legacy(tmp_path):
    pkg, prof = fake_package(tmp_path)
    assert desktop.find_webview_profiles(pkg) == [prof]
    kinds = {c["path"]: c["kind"] for c in desktop.legacy_candidates(pkg)}
    assert kinds["LocalState/legacy.db"].startswith("unknown") and kinds["LocalState/plain.db"].startswith("sqlite")


def test_desktop_acquire_copies_only_whatsapp(tmp_path):
    pkg, _ = fake_package(tmp_path)
    m = desktop.acquire(pkg, tmp_path / "case", "unit test")
    targets = [i["target"].replace("\\", "/") for i in m["items"]]
    assert any("whatsapp" in t for t in targets) and not any("other.com" in t for t in targets)
    assert all(i["copy_matches_source"] for i in m["items"])


def test_scanner_finds_plaintext_keys_in_our_client_state(tmp_path):
    """'Before' data point for the red-team: weeks 2-4 client state is plaintext."""
    app = create_app()
    st = storage.ClientState("alice", "http://t", None, pqxdh.PrekeyStore.create(n_opks=3))
    c = Client(st, TestClient(app))
    c.register()
    storage.save(st, tmp_path / "alice.json")
    rows = scan("Our messenger (week 4)", tmp_path)
    hits = [r for r in rows if r.artifact.startswith("plaintext key material")]
    assert hits and hits[0].recovered and "identity" in hits[0].notes


def test_scanner_flags_sqlite_and_high_entropy(tmp_path):
    (tmp_path / "a.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
    (tmp_path / "b.bin").write_bytes(os.urandom(70000))
    rows = {r.location: r for r in scan("t", tmp_path)}
    assert rows["a.db"].recovered and not rows["b.bin"].recovered


@win
def test_dpapi_roundtrip_and_scanner(tmp_path):
    blob = keychain.dpapi_protect(b"db-key-0123456789")
    assert keychain.is_dpapi_blob(blob)
    assert keychain.dpapi_unprotect(blob) == b"db-key-0123456789"
    # Chromium-style Local State: base64("DPAPI" + blob)
    (tmp_path / "Local State").write_text(json.dumps(
        {"os_crypt": {"encrypted_key": base64.b64encode(b"DPAPI" + blob).decode()}}))
    rows = scan("t", tmp_path)
    assert rows[0].artifact == "DPAPI-protected secret" and not rows[0].recovered
    rows = scan("t", tmp_path, try_dpapi=True)
    assert rows[0].recovered


def test_keychain_helpers():
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    kek, key = os.urandom(32), os.urandom(32)
    assert keychain.aes_kw_unwrap(kek, aes_key_wrap(kek, key)) == key
    # RFC 6070 PBKDF2-HMAC-SHA1 test vector
    assert keychain.pbkdf2(b"password", b"salt", 1, 20, "sha1").hex() == "0c60c80f961f0e71f3a9b524af6012062fe037a6"
