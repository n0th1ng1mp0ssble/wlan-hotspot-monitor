# -*- coding: utf-8 -*-
"""Generate ``backend/data/oui.csv.gz`` from the Wireshark manuf dump.

Usage::

    python tools/gen_oui.py            # re-use tools/manuf.txt
    python tools/gen_oui.py --fetch    # download a fresh copy first

The manuf file is tab separated::

    AA:BB:CC   ShortName   Vendor Name

Lines for the IEEE Registration Authority pseudo entries ("Private",
"IEEE Registration Authority") are skipped: they never identify a vendor.
"""

from __future__ import annotations

import argparse
import gzip
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SOURCE = os.path.join(HERE, "manuf.txt")
TARGET = os.path.join(ROOT, "backend", "data", "oui.csv.gz")
URL = "https://www.wireshark.org/download/automated/data/manuf"
HEADER = "#generated from https://www.wireshark.org/download/automated/data/manuf\n"


def fetch(dest: str) -> None:
    print("downloading", URL)
    with urllib.request.urlopen(URL, timeout=120) as resp:
        data = resp.read()
    with open(dest, "wb") as fh:
        fh.write(data)
    print("saved", len(data), "bytes ->", dest)


def convert(src: str) -> list:
    seen = set()
    out = []
    with open(src, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 3:
                continue
            block = parts[0].strip().upper().replace("-", ":")
            short = ",".join(parts[1].strip().split(","))
            vendor = ",".join(parts[2].strip().split(","))
            if not vendor or block in seen:
                continue
            if vendor.startswith("IEEE Registration Authority"):
                continue
            seen.add(block)
            out.append("%s,%s,%s" % (block, short, vendor))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fetch", action="store_true", help="download a fresh manuf.txt")
    ap.add_argument("--src", default=SOURCE)
    ap.add_argument("--dst", default=TARGET)
    args = ap.parse_args(argv)
    if args.fetch or not os.path.exists(args.src):
        fetch(args.src)
    rows = convert(args.src)
    with gzip.open(args.dst, "wt", encoding="utf-8", compresslevel=9, newline="\n") as fh:
        fh.write(HEADER)
        fh.write("\n".join(rows))
        fh.write("\n")
    print("wrote %d prefixes -> %s (%d bytes)" % (len(rows), args.dst, os.path.getsize(args.dst)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
