"""Forensically sound acquisition: copy a browser profile's storage folders into
a case directory and record SHA-256 hashes of every file.

Rules (from Kim et al. / Paulino et al.):
  * never launch the messaging client or the browser on the evidence;
  * work only on the copy; the source is opened read-only;
  * hash source and copy and check they match.
Close the browser first (or copy from a VM snapshot): a live LevelDB may be
mid-write, and the manifest records any file that changed during the copy.

    python -m part1_forensics.acquire --profile "%LOCALAPPDATA%/Google/Chrome/User Data/Default" \
        --case cases/case01 --authorized "Lab VM, own test account +971..., 2026-12-08"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

WHATSAPP_ORIGIN_DIR = "https_web.whatsapp.com_0"
TARGETS = [
    f"IndexedDB/{WHATSAPP_ORIGIN_DIR}.indexeddb.leveldb",
    f"IndexedDB/{WHATSAPP_ORIGIN_DIR}.indexeddb.blob",
    "Local Storage/leveldb",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)).replace("\\", "/"): sha256_file(p)
            for p in sorted(root.rglob("*")) if p.is_file()}


def acquire(profile: Path, case: Path, authorized: str, targets=TARGETS) -> dict:
    if not authorized.strip():
        raise ValueError("--authorized statement is required")
    evidence = case / "evidence"
    if evidence.exists():
        raise FileExistsError(f"{evidence} already exists; use a new case directory")
    manifest = {"tool": "part1_forensics.acquire", "started": time.time(), "source_profile": str(profile),
                "authorization": authorized, "items": []}
    for rel in targets:
        src = profile / rel
        item = {"target": rel, "present": src.exists()}
        if src.exists():
            before = hash_tree(src)
            dst = evidence / rel
            shutil.copytree(src, dst)
            after_src, copy = hash_tree(src), hash_tree(dst)
            item.update(files=copy, copy_matches_source=(copy == before),
                        source_changed_during_copy=sorted(k for k in before if before.get(k) != after_src.get(k)))
        manifest["items"].append(item)
    manifest["finished"] = time.time()
    case.mkdir(parents=True, exist_ok=True)
    (case / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", type=Path, required=True, help="browser profile dir (e.g. Chrome 'Default')")
    ap.add_argument("--case", type=Path, required=True)
    ap.add_argument("--authorized", required=True, help="who/what authorises this acquisition")
    a = ap.parse_args(argv)
    m = acquire(a.profile, a.case, a.authorized)
    for it in m["items"]:
        if not it["present"]:
            print(f"  missing : {it['target']}")
        else:
            flag = "OK" if it["copy_matches_source"] and not it["source_changed_during_copy"] else "CHANGED"
            print(f"  {flag:8}: {it['target']} ({len(it['files'])} files)")
    if any(it.get("source_changed_during_copy") for it in m["items"]):
        sys.exit("source changed during copy - close the browser and re-acquire")


if __name__ == "__main__":
    main()
