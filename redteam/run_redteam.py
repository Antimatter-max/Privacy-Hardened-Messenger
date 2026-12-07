"""Weeks 6-7 red-team: run our Part 1 tooling against our own messenger.

For each key-storage backend (plain / DPAPI / TPM):
  1. two clients chat through an in-process server;
  2. the victim's app-data folder is "imaged" (copied with hashes, acquire.py);
  3. the image is scanned (scan_target.py) and recovery is attempted
     for each adversary (recover_messenger.py);
  4. traffic sent to the victim AFTER the image is captured; if the state
     was recovered, the attacker decrypts it.

Results -> <out>/redteam.json and <out>/redteam.md. Merge with the WhatsApp
lab scan using redteam/compare.py.

    python -m redteam.run_redteam --out results/redteam
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import sys
import uuid
from dataclasses import asdict
from pathlib import Path

from fastapi.testclient import TestClient

from messenger.client import keystore, storage
from messenger.client.client import Client
from messenger.crypto import pqxdh
from messenger.server.app import create_app
from part1_forensics import acquire, recover_messenger as rm
from part1_forensics.scan_target import scan


def _client(app, user, backend, key_name=None) -> Client:
    st = storage.ClientState(user, "http://redteam", None, pqxdh.PrekeyStore.create(n_opks=5, n_pq_opks=2))
    st.sealer = keystore.SealedFile.create(backend, key_name)
    c = Client(st, TestClient(app))
    c.register()
    return c


def run_backend(backend: str, work: Path) -> dict:
    key_name = f"messenger-redteam-{uuid.uuid4().hex[:8]}" if backend == "tpm" else None
    app = create_app()
    victim, peer = _client(app, "victim", backend, key_name), _client(app, "peer", "plain")
    try:
        peer.send("victim", "before image 1")
        victim.poll()
        victim.send("peer", "reply")
        peer.poll()
        appdata = work / backend / "AppData"
        appdata.mkdir(parents=True)
        storage.save(victim.state, appdata / "victim.json")

        # 2. image the app-data folder
        case = work / backend / "case"
        manifest = acquire.acquire(appdata.parent, case, f"red-team of own messenger ({backend})",
                                   targets=["AppData"])
        image = case / "evidence" / "AppData"

        # 4. traffic after the image: captured by a network observer
        peer.send("victim", "after image: secret A")
        peer.send("victim", "after image: secret B")
        captured = [base64.b64decode(e["body"]) for e in app.state.store.queues["victim"]]

        # 3. scan + recovery per adversary
        scan_rows = [asdict(r) for r in scan(f"Our messenger ({backend})", image, try_dpapi=True)]
        recoveries = []
        for adv in rm.ADVERSARIES:
            rec, st = rm.recover(image / "victim.json", adv)
            row = asdict(rec)
            if st is not None:
                try:
                    row["captured_plaintexts"] = rm.decrypt_captured(st, "peer", captured)
                except Exception as e:
                    row["captured_plaintexts"] = f"failed: {e!r}"
            else:
                row["captured_plaintexts"] = []
            recoveries.append(row)
        return {"backend": backend, "image_hash_ok": all(i.get("copy_matches_source") for i in manifest["items"]),
                "scan": scan_rows, "recovery": recoveries}
    finally:
        if backend == "tpm":
            try:
                keystore.TpmBackend(key_name).destroy()
            except keystore.KeystoreError:
                pass


def to_markdown(results: list[dict]) -> str:
    lines = ["| Backend | Adversary | DEK | Identity key | Sessions | Captured msgs read | Evidence | Why |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        for rec in r["recovery"]:
            read = rec["captured_plaintexts"]
            n = len(read) if isinstance(read, list) else 0
            lines.append(f"| {r['backend']} | {rec['adversary']} | {'yes' if rec['dek_recovered'] else 'no'} | "
                         f"{'yes' if rec['identity_key_recovered'] else 'no'} | {rec['sessions_recovered']} | "
                         f"{n} | {rec['evidence']} | {rec['note']} |")
    lines.append("")
    lines.append("Adversaries: offline = disk image on another machine; user = also has the user's Windows "
                 "password/session; live = malware on the unlocked victim machine (out of scope).")
    return "\n".join(lines)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("results/redteam"))
    ap.add_argument("--backends", nargs="+", default=None)
    a = ap.parse_args(argv)
    backends = a.backends or (["plain"] + (["dpapi"] if sys.platform == "win32" else [])
                              + (["tpm"] if keystore.tpm_available() else []))
    work = a.out / "work"
    if work.exists():
        shutil.rmtree(work)
    results = [run_backend(b, work) for b in backends]
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "redteam.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    from part1_forensics import report as rep
    rep.write([rep.Artifact(**row) for r in results for row in r["scan"]], a.out, stem="scan_ours")
    md = to_markdown(results)
    (a.out / "redteam.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
