"""Red-team: point the Part 1 method at OUR messenger.

Given a copy of a client's state file (from a disk image), try to unwrap the
data-encryption key the way each kind of endpoint adversary could:

  offline    a disk image analysed on another machine, no user password.
             plain -> yes;  DPAPI -> no (needs the user's master key/password);
             TPM -> no (key is sealed to the victim's TPM).
  user       an attacker who also has the user's Windows password / session
             (modelled by calling DPAPI as the current user on the lab VM).
             plain -> yes;  DPAPI -> yes;  TPM -> no from the file alone.
  live       malware running as the user on the unlocked victim machine
             (OUT OF SCOPE in our threat model - shown for honesty):
             everything falls, including TPM, because the TPM unwraps for
             any process of that user.

If the DEK is recovered, the attacker loads the full client state and can
decrypt captured ciphertexts / read future messages - `decrypt_captured`
demonstrates that impact.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from messenger.client import keystore, storage

from . import keychain
from .scan_target import MESSENGER_DPAPI_ENTROPY

ADVERSARIES = ("offline", "user", "live")


@dataclass
class Recovery:
    file: str
    backend: str
    adversary: str
    dek_recovered: bool
    state_decrypted: bool
    identity_key_recovered: bool
    sessions_recovered: int
    note: str = ""
    evidence: str = "executed"   # "executed" = the tool actually tried; "by design" = argued, not run


def _unwrap(env: dict, adversary: str) -> tuple[bytes | None, str, str]:
    backend = env["backend"]
    wrapped = base64.b64decode(env["wrapped_dek"])
    if backend == "plain":
        return wrapped, "DEK stored in the file", "executed"
    if backend == "dpapi":
        if adversary == "offline":
            return (None, "DPAPI blob needs the user's master key (password); not available offline",
                    "by design (needs a 2nd machine to test)")
        try:
            return (keychain.dpapi_unprotect(wrapped, MESSENGER_DPAPI_ENTROPY), "DPAPI unprotected as the user",
                    "executed")
        except OSError as e:
            return None, str(e), "executed"
    if backend == "tpm":
        if adversary != "live":
            return (None, f"DEK wrapped by non-exportable TPM key '{env['key_name']}'; the file alone is useless",
                    "by design (TPM key cannot be exported)")
        try:
            return (keystore.TpmBackend(env["key_name"]).unwrap(wrapped),
                    "TPM unwrapped by a process of the user (live)", "executed")
        except keystore.KeystoreError as e:
            return None, f"live TPM unwrap failed: {e}", "executed"
    return None, f"unknown backend {backend}", "executed"


def recover(path: Path, adversary: str) -> tuple[Recovery, storage.ClientState | None]:
    raw = path.read_bytes()
    env = json.loads(raw)
    if "backend" not in env:  # legacy plaintext state (weeks 2-4)
        st = storage.ClientState.from_dict(env)
        return Recovery(path.name, "none", adversary, True, True, True, len(st.sessions),
                        "plaintext state file"), st
    dek, note, evidence = _unwrap(env, adversary)
    if dek is None:
        return Recovery(path.name, env["backend"], adversary, False, False, False, 0, note, evidence), None
    header = {k: env[k] for k in ("v", "backend", "key_name", "wrapped_dek")}
    ad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    pt = AESGCM(dek).decrypt(base64.b64decode(env["nonce"]), base64.b64decode(env["ct"]), ad)
    st = storage.ClientState.from_dict(json.loads(pt))
    return Recovery(path.name, env["backend"], adversary, True, True, True, len(st.sessions), note, evidence), st


def decrypt_captured(state: storage.ClientState, peer: str, wire_messages: list[bytes]) -> list[str]:
    """With a stolen state, decrypt ciphertexts captured on the network that
    were sent to the victim AFTER the image was taken."""
    sess = state.sessions[peer]
    return [sess.decrypt(m).decode() for m in wire_messages]
