"""Read Chromium IndexedDB / Local Storage copies (via ccl_chromium_reader)
and turn values into plain Python so the rest of the tool can be tested
without real browser data."""
from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Iterable, Iterator, Protocol


class RecordSource(Protocol):
    def records(self, db: str, store: str) -> Iterable[dict]: ...


def plain(v: Any) -> Any:
    """Convert ccl / V8-deserialised values to dict / list / bytes / str / numbers."""
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, dict):
        return {str(k): plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [plain(x) for x in v]
    if hasattr(v, "buffer") and isinstance(getattr(v, "buffer"), (bytes, bytearray)):  # typed arrays
        return bytes(v.buffer)
    if hasattr(v, "items"):
        try:
            return {str(k): plain(x) for k, x in v.items()}
        except Exception:
            pass
    return v


def get_path(rec: dict, path: str) -> Any:
    """'a.b.0.c' -> rec['a']['b'][0]['c'];  None if missing."""
    cur: Any = rec
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def to_bytes(v: Any, encoding: str = "raw") -> bytes | None:
    if v is None:
        return None
    if encoding == "base64" and isinstance(v, str):
        return base64.b64decode(v)
    if encoding == "hex" and isinstance(v, str):
        return bytes.fromhex(v)
    if encoding == "utf8" and isinstance(v, str):
        return v.encode()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, list) and all(isinstance(x, int) and 0 <= x < 256 for x in v):
        return bytes(v)
    if isinstance(v, dict) and all(k.isdigit() for k in v):  # {"0":12,"1":34,...}
        return bytes(v[str(i)] for i in range(len(v)))
    raise TypeError(f"cannot convert {type(v).__name__} to bytes with encoding={encoding}")


class IdbSource:
    """RecordSource over a copied `<origin>.indexeddb.leveldb` folder."""

    def __init__(self, leveldb_dir: Path, blob_dir: Path | None = None):
        from ccl_chromium_reader import ccl_chromium_indexeddb as idb
        self._db = idb.WrappedIndexDB(leveldb_dir, blob_dir if blob_dir and blob_dir.exists() else None)

    def inventory(self) -> list[dict]:
        out = []
        for dbid in self._db.database_ids:
            db = self._db[dbid.dbid_no]
            for name in db.object_store_names:
                store = db.get_object_store_by_name(name)
                n, fields = 0, set()
                for rec in store.iterate_records(live_only=True):
                    n += 1
                    if isinstance(rec.value, dict) or hasattr(rec.value, "keys"):
                        fields.update(str(k) for k in rec.value.keys())
                out.append({"db": db.name, "origin": db.origin, "store": name,
                            "records": n, "fields": sorted(fields)})
        return out

    def records(self, db: str, store: str) -> Iterator[dict]:
        s = self._db[db].get_object_store_by_name(store)
        for rec in s.iterate_records(live_only=True):
            v = plain(rec.value)
            yield v if isinstance(v, dict) else {"_value": v, "_key": plain(rec.key.value)}

    def close(self) -> None:
        self._db.close()


def localstorage_items(leveldb_dir: Path, origin_substr: str = "whatsapp") -> dict[str, str]:
    """Latest live Local Storage values for origins containing `origin_substr`."""
    from ccl_chromium_reader import ccl_chromium_localstorage as ls
    db = ls.LocalStoreDb(leveldb_dir)
    out: dict[str, str] = {}
    try:
        for sk in db.iter_storage_keys():
            if origin_substr in sk:
                for rec in db.iter_records_for_storage_key(sk):
                    if rec.is_live:
                        out[rec.script_key] = rec.value
    finally:
        db.close()
    return out
