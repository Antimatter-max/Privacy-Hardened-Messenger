"""Known-answer tests from the RFCs / NIST, so we know the primitives are wired correctly."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from messenger.crypto import primitives as p

h = bytes.fromhex


def test_x25519_rfc7748_5_2():
    k = X25519PrivateKey.from_private_bytes(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
    u = h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    assert p.dh(k, u) == h("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")


def test_hkdf_rfc5869_case1():
    okm = p.hkdf(b"\x0b" * 22, 42, h("f0f1f2f3f4f5f6f7f8f9"), salt=h("000102030405060708090a0b0c"))
    assert okm == h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")


def test_ed25519_rfc8032_test1():
    sk = Ed25519PrivateKey.from_private_bytes(h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    assert p.sig_pub(sk) == h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    assert p.sign(sk, b"") == h(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b")


def test_aes256gcm_mcgrew_viega_case14():
    ct = AESGCM(b"\x00" * 32).encrypt(b"\x00" * 12, b"\x00" * 16, None)
    assert ct == h("cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919")


def test_mlkem768_sizes_and_roundtrip():
    sk = p.kem_gen()
    pk = p.kem_pub(sk)
    ss, ct = p.kem_encap(pk)
    assert len(pk) == p.MLKEM768_PK_LEN and len(ct) == p.MLKEM768_CT_LEN and len(ss) == 32
    assert p.kem_decap(sk, ct) == ss


def test_mlkem768_implicit_rejection():
    sk = p.kem_gen()
    ss, ct = p.kem_encap(p.kem_pub(sk))
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    assert p.kem_decap(sk, bad) != ss  # FIPS 203: tampered ct gives a pseudorandom secret
