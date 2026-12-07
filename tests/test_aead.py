import os

import pytest
from cryptography.exceptions import InvalidTag

from messenger.crypto import aead


def test_roundtrip():
    k = os.urandom(32)
    assert aead.decrypt(k, aead.encrypt(k, b"hi", b"ad"), b"ad") == b"hi"


@pytest.mark.parametrize("where", ["nonce", "body", "tag"])
def test_tamper_detected(where):
    k = os.urandom(32)
    blob = bytearray(aead.encrypt(k, b"hello world", b"ad"))
    idx = {"nonce": 0, "body": aead.NONCE_LEN, "tag": len(blob) - 1}[where]
    blob[idx] ^= 1
    with pytest.raises(InvalidTag):
        aead.decrypt(k, bytes(blob), b"ad")


def test_wrong_ad_rejected():
    k = os.urandom(32)
    with pytest.raises(InvalidTag):
        aead.decrypt(k, aead.encrypt(k, b"x", b"alice->bob"), b"mallory->bob")


def test_bad_key_length():
    with pytest.raises(ValueError):
        aead.encrypt(b"short", b"x")
