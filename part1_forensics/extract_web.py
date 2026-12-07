"""WhatsApp Web extractor (Part 1, RQ1/RQ2).

Works only on a case directory made by `acquire.py`; never touches the live
browser profile.

    # 1. see what is in the copy (db / store / field names, record counts)
    python -m part1_forensics.extract_web inventory --case cases/case01
    # 2. fill profiles/whatsapp_web.json from Kim et al. + the inventory, then
    python -m part1_forensics.extract_web decrypt --case cases/case01 \
        --profile part1_forensics/profiles/whatsapp_web.json [--salt-hex ...]
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import report
from .acquire import WHATSAPP_ORIGIN_DIR
from .hkdf_aescbc import cbc_decrypt, derive_key
from .idb_reader import IdbSource, RecordSource, get_path, localstorage_items, to_bytes


class ProfileError(Exception):
    pass


@dataclass
class Result:
    params: dict[str, str] = field(default_factory=dict)   # name -> "found:<src>" / "missing" / "supplied"
    messages: list[dict] = field(default_factory=list)
    failed: int = 0
    errors: list[str] = field(default_factory=list)


def _check_profile(profile: dict) -> None:
    todo = [k for k, v in _walk(profile) if v == "TODO"]
    if todo:
        raise ProfileError("profile still has TODO values: " + ", ".join(todo))


def _walk(d, prefix=""):
    if isinstance(d, dict):
        for k, v in d.items():
            if not k.startswith("_"):
                yield from _walk(v, f"{prefix}{k}.")
    else:
        yield prefix.rstrip("."), d


def _global_param(spec: dict, src: RecordSource, ls: dict) -> bytes | None:
    kind = spec["from"]
    if kind == "const":
        return bytes.fromhex(spec["value_hex"]) if spec.get("value_hex") is not None else None
    if kind == "missing":
        return None
    if kind == "localstorage":
        return to_bytes(ls.get(spec["key"]), spec.get("encoding", "utf8"))
    if kind == "idb":
        for rec in src.records(spec["db"], spec["store"]):
            v = get_path(rec, spec["field"])
            if v is not None:
                return to_bytes(v, spec.get("encoding", "raw"))
        return None
    raise ProfileError(f"unknown param source {kind!r}")


def decrypt_all(profile: dict, src: RecordSource, ls: dict | None = None,
                overrides: dict[str, bytes] | None = None) -> Result:
    _check_profile(profile)
    ls, overrides = ls or {}, overrides or {}
    res = Result()
    kdf, mspec = profile["kdf"], profile["messages"]

    globals_: dict[str, bytes | None] = {}
    per_msg: dict[str, dict] = {}
    for name in ("ikm", "salt", "info"):
        spec = profile["params"][name]
        if name in overrides:
            globals_[name] = overrides[name]
            res.params[name] = "supplied"
        elif spec.get("scope") == "per_message":
            per_msg[name] = spec
            res.params[name] = f"per_message:{spec['field']}"
        else:
            v = _global_param(spec, src, ls)
            globals_[name] = v
            res.params[name] = f"found:{spec['from']}" if v is not None else "missing"

    if res.params.get("ikm") == "missing":
        res.errors.append("IKM not found - check the profile against the inventory")
        return res
    if res.params.get("salt") == "missing":
        res.errors.append("salt not in local storage (expected, Kim et al.); "
                          "supply --salt-hex from the handshake capture to decrypt")
        return res

    key_cache: dict[tuple, bytes] = {}
    for rec in src.records(mspec["db"], mspec["store"]):
        iv = to_bytes(get_path(rec, mspec["iv_field"]), mspec.get("encoding", "raw"))
        ct = to_bytes(get_path(rec, mspec["ct_field"]), mspec.get("encoding", "raw"))
        if iv is None or ct is None:
            continue  # not an encrypted message record (system event etc.)
        p = dict(globals_)
        for name, spec in per_msg.items():
            p[name] = to_bytes(get_path(rec, spec["field"]), spec.get("encoding", "raw"))
        ck = (p["ikm"], p["salt"], p["info"])
        if ck not in key_cache:
            key_cache[ck] = derive_key(p["ikm"], p["salt"], p["info"], kdf["key_length"], kdf["hash"])
        meta = {k: get_path(rec, f) for k, f in mspec.get("meta_fields", {}).items()}
        try:
            pt = cbc_decrypt(key_cache[ck], iv, ct)
            meta["plaintext"] = pt.decode("utf-8", errors="replace")
            res.messages.append(meta)
        except Exception as e:
            res.failed += 1
            if len(res.errors) < 5:
                res.errors.append(f"record {meta.get('id')}: {e}")
    return res


def _case_paths(case: Path) -> tuple[Path, Path, Path]:
    """Locate the copied IndexedDB / Local Storage, for both browser cases
    (acquire.py) and Desktop WebView2 cases (desktop.py)."""
    ev = case / "evidence"
    found = sorted(ev.rglob(f"IndexedDB/{WHATSAPP_ORIGIN_DIR}.indexeddb.leveldb")) or \
        sorted(ev.rglob("IndexedDB/*whatsapp*.indexeddb.leveldb"))
    if not found:
        raise ProfileError(f"no WhatsApp IndexedDB copy under {ev}")
    idb = found[0]
    prof = idb.parent.parent
    return idb, idb.with_name(idb.name.replace(".leveldb", ".blob")), prof / "Local Storage" / "leveldb"


def cmd_inventory(a) -> None:
    idb_dir, blob_dir, ls_dir = _case_paths(a.case)
    src = IdbSource(idb_dir, blob_dir)
    inv = src.inventory()
    src.close()
    ls_keys = sorted(localstorage_items(ls_dir)) if ls_dir.exists() else []
    out = a.case / "out"
    out.mkdir(exist_ok=True)
    (out / "idb_inventory.json").write_text(json.dumps({"indexeddb": inv, "localstorage_keys": ls_keys}, indent=2))
    for s in inv:
        print(f"{s['db']:30} {s['store']:30} {s['records']:6}  fields: {', '.join(s['fields'][:8])}")
    print(f"Local Storage keys: {len(ls_keys)}  -> {out / 'idb_inventory.json'}")


def cmd_decrypt(a) -> None:
    profile = json.loads(a.profile.read_text())
    idb_dir, blob_dir, ls_dir = _case_paths(a.case)
    overrides = {"salt": bytes.fromhex(a.salt_hex)} if a.salt_hex else {}
    src = IdbSource(idb_dir, blob_dir)
    ls = localstorage_items(ls_dir) if ls_dir.exists() else {}
    try:
        res = decrypt_all(profile, src, ls, overrides)
    finally:
        src.close()
    out = a.case / "out"
    out.mkdir(exist_ok=True)
    if res.messages:
        with open(out / "messages.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(res.messages[0]))
            w.writeheader()
            w.writerows(res.messages)
    (out / "extraction_report.json").write_text(json.dumps(
        {"profile": str(a.profile), "whatsapp_web_version": profile.get("whatsapp_web_version"),
         "params": res.params, "decrypted": len(res.messages), "failed": res.failed, "errors": res.errors}, indent=2))
    loc = {"ikm": profile["params"]["ikm"], "salt": profile["params"]["salt"], "info": profile["params"]["info"]}
    report.write([report.Artifact("WhatsApp Web", f"HKDF {n}", json.dumps(loc[n]), "browser storage, no OS protection",
                                  res.params[n] != "missing", res.params[n]) for n in loc]
                 + [report.Artifact("WhatsApp Web", "message bodies", f"{profile['messages']['db']}/"
                                    f"{profile['messages']['store']}", "AES-CBC under HKDF key",
                                    bool(res.messages), f"{len(res.messages)} decrypted, {res.failed} failed")],
                 out)
    print(f"params: {res.params}\ndecrypted {len(res.messages)}, failed {res.failed}")
    for e in res.errors:
        print("  " + e)
    if not res.messages:
        sys.exit(1)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("inventory"); s.add_argument("--case", type=Path, required=True); s.set_defaults(fn=cmd_inventory)
    s = sub.add_parser("decrypt"); s.add_argument("--case", type=Path, required=True)
    s.add_argument("--profile", type=Path, required=True); s.add_argument("--salt-hex")
    s.set_defaults(fn=cmd_decrypt)
    a = ap.parse_args(argv)
    try:
        a.fn(a)
    except ProfileError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
