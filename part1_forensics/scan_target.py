"""Generic "what can an endpoint adversary recover?" scanner.

Walks a copied app-data folder and reports, per file:
  * plaintext SQLite databases;
  * files with an unknown header but high entropy (likely encrypted stores);
  * LevelDB stores (Chromium IndexedDB / Local Storage);
  * DPAPI blobs, raw or base64-encoded inside JSON (e.g. Chromium's
    os_crypt.encrypted_key) - optionally tries to unprotect them (lab VM only);
  * JSON fields whose name looks like key material and whose value decodes to
    16/32/64 bytes - i.e. private keys stored in plaintext.

The same scan is run on WhatsApp and on our messenger (weeks 6-7) and the two
inventories are compared.

    python -m part1_forensics.scan_target --target "Our messenger" --dir <copy> --out cases/scan01 [--try-dpapi]
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import math
import re
from collections import Counter
from pathlib import Path

from . import keychain, report

KEY_NAME = re.compile(r"(priv|private|secret|seed|token|^key$|_key$|^rk$|^ck[sr]?$|^mk$|^dh[s]?$|^sig$)", re.I)
KEY_LENGTHS = {16, 32, 64}
SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_READ = 8 << 20


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def _b64(v: str) -> bytes | None:
    if not isinstance(v, str) or len(v) < 16:
        return None
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        return None


def _walk_json(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_json(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_json(v, f"{path}[{i}]")
    else:
        yield path, obj


# Our messenger's sealed state file (messenger/client/keystore.py). The attacker
# is assumed to know the (public) client code, including the DPAPI entropy.
MESSENGER_DPAPI_ENTROPY = b"messenger-dek-v1"


def scan_sealed_state(target: str, rel: str, env: dict, try_dpapi: bool) -> report.Artifact:
    backend = env.get("backend")
    wrapped = base64.b64decode(env.get("wrapped_dek", ""))
    art = f"encrypted client state ({backend}-wrapped DEK)"
    if backend == "plain":
        return report.Artifact(target, art, rel, "none (DEK stored in file)", True, "DEK readable in file")
    if backend == "tpm":
        return report.Artifact(target, art, rel, "TPM (non-exportable RSA-2048 OAEP key)", False,
                               f"key '{env.get('key_name')}' never leaves the TPM; offline unwrap infeasible")
    if backend == "dpapi":
        if not try_dpapi:
            return report.Artifact(target, art, rel, "DPAPI (user)", False,
                                   "not attempted; rerun with --try-dpapi (lab VM, same user)")
        try:
            dek = keychain.dpapi_unprotect(wrapped, MESSENGER_DPAPI_ENTROPY)
            return report.Artifact(target, art, rel, "DPAPI (user)", True,
                                   f"DEK unwrapped as current user ({len(dek)} bytes) -> state decryptable")
        except OSError as e:
            return report.Artifact(target, art, rel, "DPAPI (user)", False, str(e))
    return report.Artifact(target, art, rel, "unknown", False, f"backend {backend!r}")


def scan_json(target: str, rel: str, data: bytes, try_dpapi: bool) -> list[report.Artifact]:
    try:
        obj = json.loads(data)
    except Exception:
        return []
    if isinstance(obj, dict) and {"backend", "wrapped_dek", "ct"} <= obj.keys():
        return [scan_sealed_state(target, rel, obj, try_dpapi)]
    keys, dpapi = [], []
    for path, v in _walk_json(obj):
        raw = _b64(v)
        if raw is None:
            continue
        leaf = re.split(r"[.\[]", path)[-1].rstrip("]")
        if keychain.is_dpapi_blob(raw) or keychain.is_dpapi_blob(raw[5:]):  # Chromium prefixes b"DPAPI"
            dpapi.append((path, raw if keychain.is_dpapi_blob(raw) else raw[5:]))
        elif len(raw) in KEY_LENGTHS and KEY_NAME.search(leaf):
            keys.append(path)
    rows = []
    if keys:
        rows.append(report.Artifact(target, f"plaintext key material ({len(keys)} fields)", rel,
                                    "none (plaintext JSON)", True, "e.g. " + ", ".join(keys[:5])))
    for path, blob in dpapi:
        rows.append(_dpapi_row(target, f"{rel}:{path}", blob, try_dpapi))
    return rows


def _dpapi_row(target: str, loc: str, blob: bytes, try_dpapi: bool) -> report.Artifact:
    if not try_dpapi:
        return report.Artifact(target, "DPAPI-protected secret", loc, "DPAPI (user)", False,
                               "not attempted; rerun with --try-dpapi on the lab VM as the same user")
    try:
        secret = keychain.dpapi_unprotect(blob)
        return report.Artifact(target, "DPAPI-protected secret", loc, "DPAPI (user)", True,
                               f"unprotected as current user: {len(secret)} bytes")
    except OSError as e:
        return report.Artifact(target, "DPAPI-protected secret", loc, "DPAPI (user)", False, str(e))


def scan(target: str, root: Path, try_dpapi: bool = False) -> list[report.Artifact]:
    rows: list[report.Artifact] = []
    leveldb_dirs = {p.parent for p in root.rglob("CURRENT") if any(p.parent.glob("MANIFEST-*"))}
    for d in sorted(leveldb_dirs):
        rows.append(report.Artifact(target, "LevelDB store", str(d.relative_to(root)),
                                    "none at rest (app-level encryption, if any, inside values)", True,
                                    "parse with idb_reader / extract_web"))
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.parent in leveldb_dirs:
            continue
        rel = str(f.relative_to(root)).replace("\\", "/")
        data = f.read_bytes()[:MAX_READ]
        if data.startswith(SQLITE_MAGIC):
            rows.append(report.Artifact(target, "SQLite database", rel, "none (plaintext SQLite)", True))
        elif keychain.is_dpapi_blob(data):
            rows.append(_dpapi_row(target, rel, data, try_dpapi))
        elif data[:1] in (b"{", b"[") and (found := scan_json(target, rel, data, try_dpapi)):
            rows.extend(found)
        elif len(data) >= 1024 and entropy(data[:65536]) > 7.9:
            rows.append(report.Artifact(target, "high-entropy file (likely encrypted)", rel,
                                        "unknown", False, f"entropy {entropy(data[:65536]):.2f} bits/byte"))
    return rows


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help='label, e.g. "WhatsApp Desktop"')
    ap.add_argument("--dir", type=Path, required=True, help="COPY of the app data folder")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--try-dpapi", action="store_true", help="attempt CryptUnprotectData (lab VM, same user)")
    a = ap.parse_args(argv)
    rows = scan(a.target, a.dir, a.try_dpapi)
    report.write(rows, a.out, stem="scan")
    for r in rows:
        print(f"{'RECOVERED' if r.recovered else 'protected':9}  {r.artifact:40} {r.location}")
    print(f"{sum(r.recovered for r in rows)}/{len(rows)} artifacts recoverable -> {a.out / 'scan.csv'}")


if __name__ == "__main__":
    main()
