"""WhatsApp Desktop for Windows (Part 1).

Since mid-2025 the Store app is a WebView2 wrapper around WhatsApp Web, so its
messages live in a Chromium (WebView2) profile inside the app package, with
the same IndexedDB layout as the browser version. This module finds those
profiles in an app package folder, acquires them with hashing, and lists any
legacy (UWP-era) database files so they can be examined separately.

    python -m part1_forensics.desktop find    --package "%LOCALAPPDATA%/Packages/<WhatsApp package>"
    python -m part1_forensics.desktop acquire --package ... --case cases/desktop01 --authorized "..."
    python -m part1_forensics.extract_web inventory --case cases/desktop01      # same pipeline as Web
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import acquire as acq

IDB_GLOB = "*whatsapp*.indexeddb.leveldb"
SQLITE_MAGIC = b"SQLite format 3\x00"


def find_packages(packages_root: Path) -> list[Path]:
    return sorted(p for p in packages_root.glob("*WhatsApp*") if p.is_dir())


def find_webview_profiles(package: Path) -> list[Path]:
    """Chromium profile dirs (parents of IndexedDB/) holding WhatsApp origins."""
    return sorted({p.parent.parent for p in package.rglob(f"IndexedDB/{IDB_GLOB}") if p.is_dir()})


def legacy_candidates(package: Path, max_files: int = 500) -> list[dict]:
    """Database-like files outside the WebView2 profiles (e.g. UWP-era SEE
    databases). Plain SQLite is readable; an unknown header on a .db file
    suggests page-level encryption (SQLite SEE / SQLCipher)."""
    webview = set(find_webview_profiles(package))
    out = []
    for f in package.rglob("*"):
        if len(out) >= max_files:
            break
        if not f.is_file() or any(w in f.parents for w in webview):
            continue
        if f.suffix.lower() not in {".db", ".sqlite", ".dat"} and "db" not in f.name.lower():
            continue
        with open(f, "rb") as fh:
            head = fh.read(16)
        out.append({"path": str(f.relative_to(package)).replace(os.sep, "/"), "size": f.stat().st_size,
                    "kind": "sqlite (plaintext)" if head == SQLITE_MAGIC else "unknown header (encrypted?)"})
    return out


def acquire(package: Path, case: Path, authorized: str) -> dict:
    targets = []
    for prof in find_webview_profiles(package):
        rel = prof.relative_to(package)
        for idb in (prof / "IndexedDB").glob("*whatsapp*"):
            targets.append(str(rel / "IndexedDB" / idb.name))
        if (prof / "Local Storage" / "leveldb").exists():
            targets.append(str(rel / "Local Storage" / "leveldb"))
    if not targets:
        raise FileNotFoundError("no WhatsApp WebView2 profile found in package")
    m = acq.acquire(package, case, authorized, targets=targets)
    m["legacy_candidates"] = legacy_candidates(package)
    (case / "manifest.json").write_text(json.dumps(m, indent=2))
    return m


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("find"); s.add_argument("--package", type=Path)
    s = sub.add_parser("acquire"); s.add_argument("--package", type=Path, required=True)
    s.add_argument("--case", type=Path, required=True); s.add_argument("--authorized", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "find":
        pkgs = [a.package] if a.package else find_packages(Path(os.environ["LOCALAPPDATA"]) / "Packages")
        for pkg in pkgs:
            print(pkg)
            for prof in find_webview_profiles(pkg):
                print(f"  WebView2 profile: {prof}")
            for c in legacy_candidates(pkg):
                print(f"  legacy file: {c['path']} ({c['size']} B, {c['kind']})")
    else:
        m = acquire(a.package, a.case, a.authorized)
        for it in m["items"]:
            print(f"  {'OK' if it.get('copy_matches_source') else 'CHECK':6} {it['target']}")
        print(f"  {len(m['legacy_candidates'])} legacy candidate files listed in manifest")


if __name__ == "__main__":
    main()
