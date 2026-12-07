"""Artifact inventory: one row per artifact found, with how it is protected and
whether we recovered it. The same format is used for WhatsApp and (week 6-7)
for our own messenger, so the red-team table is a direct diff of two files."""
from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Artifact:
    target: str          # e.g. "WhatsApp Web", "Our messenger"
    artifact: str        # e.g. "message key IKM"
    location: str        # e.g. "IndexedDB model-storage/user"
    protection: str      # e.g. "none (plaintext in IndexedDB)", "DPAPI", "TPM-wrapped"
    recovered: bool
    notes: str = ""


def write(rows: list[Artifact], out_dir: Path, stem: str = "inventory") -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / f"{stem}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(Artifact.__dataclass_fields__))
        w.writeheader()
        w.writerows(asdict(r) for r in rows)
    (out_dir / f"{stem}.json").write_text(json.dumps([asdict(r) for r in rows], indent=2))
