"""Merge scan inventories (scan.csv / inventory.csv from scan_target.py and
extract_web.py) of several targets into one markdown table for the report.

    python -m redteam.compare cases/wa_web/out/inventory.csv cases/wa_desktop_scan/scan.csv \
        results/redteam/scan_ours.csv --out results/redteam/comparison.md
"""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path


def load(paths: list[Path]) -> list[dict]:
    rows = []
    for p in paths:
        with open(p, newline="", encoding="utf-8") as f:
            rows.extend(csv.DictReader(f))
    return rows


def to_markdown(rows: list[dict]) -> str:
    by_target = defaultdict(list)
    for r in rows:
        by_target[r["target"]].append(r)
    out = ["| Target | Artifact | Protection | Recovered | Notes |", "|---|---|---|---|---|"]
    for target, items in by_target.items():
        for r in items:
            rec = "**yes**" if r["recovered"] in ("True", "true", "1") else "no"
            out.append(f"| {target} | {r['artifact']} | {r['protection']} | {rec} | {r.get('notes', '')} |")
    out += ["", "| Target | Artifacts | Recovered |", "|---|---|---|"]
    for target, items in by_target.items():
        n = sum(r["recovered"] in ("True", "true", "1") for r in items)
        out.append(f"| {target} | {len(items)} | {n} |")
    return "\n".join(out)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csvs", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    md = to_markdown(load(a.csvs))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
