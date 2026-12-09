# -*- coding: utf-8 -*-
"""IEEE OUI / MA-M / MA-S registry lookup.

The full snapshot (~59k assignments) ships as ``oui.csv.gz`` in this directory,
loaded lazily (about 60 ms on first lookup) and never written back.  Keeping the
raw file out of the package also keeps the source tree small.

CSV layout, one record per line::

    AA:BB:CC,ShortName,Vendor Name

``ShortName`` is Wireshark's abbreviated vendor id, ``Vendor Name`` is the
registry name.  Regenerate with ``tools/gen_oui.py``.
"""

from __future__ import annotations

import gzip
import os

CSV_NAME = "oui.csv.gz"

_table = None


def _csv_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), CSV_NAME)


def _load():
    global _table
    if _table is not None:
        return _table
    table = {}
    try:
        with gzip.open(_csv_path(), "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\r\n")
                if not line or line[0] == "#":
                    continue
                parts = line.split(",", 2)
                if len(parts) != 3:
                    continue
                table[parts[0]] = (parts[1], parts[2])
    except OSError:
        pass
    _table = table
    return table


def _prefixes(mac: str):
    mac = (mac or "").upper().replace("-", ":")
    if len(mac) < 8:
        return ()
    out = []
    # 36 bit MA-S, 28 bit MA-M, 24 bit OUI
    for chars in (14, 12, 8):
        if len(mac) >= chars:
            out.append(mac[:chars])
    return out


def lookup(mac: str):
    """Return ``(short, vendor)`` for a MAC, or ``None`` if unassigned."""
    table = _load()
    for prefix in _prefixes(mac):
        hit = table.get(prefix)
        if hit is not None:
            return hit
    return None


def vendor_of(mac: str) -> str:
    hit = lookup(mac)
    return hit[1] if hit else ""


def short_of(mac: str) -> str:
    hit = lookup(mac)
    return hit[0] if hit else ""


def assigned(mac: str) -> bool:
    return lookup(mac) is not None


def size() -> int:
    return len(_load())


def is_virtual(mac: str) -> bool:
    """True for locally administered (second bit of first octet) addresses.

    Randomized MACs (iOS / Android privacy) and hypervisor NICs set this bit,
    which is exactly what the GUI flags as "随机 MAC".
    """
    try:
        first = int(mac.replace("-", ":")[:2], 16)
    except ValueError:
        return False
    return bool(first & 0x02)
