#!/usr/bin/env python3
"""Compare two batch runs of mailchecker CSV output, domain by domain.

Usage:
    python tools/compare_runs.py OLD_DIR NEW_DIR [--include-blocklists]

Each directory holds the per-domain CSV files of one batch run (searched
recursively). For every domain present in both runs, the findings of each
check are compared, with numbers masked so that changing counts, serials and
dates don't show up as differences. Domains whose overall status or findings
changed are listed with the findings removed (-) and added (+), followed by a
tally of changes by status and check.

Blocklist findings are left out by default: listings come and go between runs
for reasons unrelated to the tool.
"""

from __future__ import annotations

import argparse
import collections
import csv
import glob
import os
import re
import sys


def load(directory: str) -> dict[str, dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for path in glob.glob(os.path.join(directory, "**", "*.csv"), recursive=True):
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                rows[row["domain"]] = row
    return rows


def findings(row: dict[str, str], include_blocklists: bool) -> set[str]:
    out = set()
    for col, value in row.items():
        if not col.endswith("_findings") or not value:
            continue
        check = col[: -len("_findings")]
        if check == "blocklists" and not include_blocklists:
            continue
        for f in value.split(" | "):
            out.add(f"{check}: {re.sub(r'[0-9]+', '#', f.strip())[:160]}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--include-blocklists", action="store_true")
    args = ap.parse_args()
    old, new = load(args.old), load(args.new)
    if not old or not new:
        print("No CSV rows found in one of the directories.", file=sys.stderr)
        return 2
    common = sorted(set(old) & set(new))
    print(f"domains in both runs: {len(common)}; only in old: {len(set(old) - set(new))}; "
          f"only in new: {len(set(new) - set(old))}")
    tally: collections.Counter[str] = collections.Counter()
    for d in common:
        o, n = old[d], new[d]
        fo, fn = findings(o, args.include_blocklists), findings(n, args.include_blocklists)
        removed, added = fo - fn, fn - fo
        if not (removed or added or o["overall_status"] != n["overall_status"]):
            continue
        print(f"\n## {d}: {o['overall_status']} -> {n['overall_status']}")
        for sign, items in (("-", removed), ("+", added)):
            for x in sorted(items):
                print(f"  {sign} {x}")
                m = re.match(r"(\w+): \[(\w+)\]", x)
                if m:
                    tally[f"{sign}{m.group(2)} {m.group(1)}"] += 1
    print("\nchanges by status and check:")
    for k, v in tally.most_common():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
