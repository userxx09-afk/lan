"""MAC address -> the company the IEEE registered that address block to.

The IEEE Registration Authority is the only authority for MAC prefixes: every maker (HP, Sharp, Apple, Cisco...)
buys its blocks there, and no maker publishes a list of its own that is more complete. Three block sizes exist:
  MA-L  24-bit prefix ("OUI", 00-1B-A9 = Brother)              https://standards-oui.ieee.org/oui/oui.csv
  MA-M  28-bit prefix (8C-1F-64-A...)                           https://standards-oui.ieee.org/oui28/mam.csv
  MA-S  36-bit prefix (70-B3-D5-12-3...), and the older IAB     https://standards-oui.ieee.org/oui36/oui36.csv
                                                                https://standards-oui.ieee.org/iab/iab.csv
Lookups try the longest prefix first, so a small company inside a shared block (whose 24-bit owner is just
"IEEE Registration Authority") gets its own name.

Where the lists come from, best first:
  1. A copy this server downloaded from the IEEE (every REFRESH_DAYS days, or Settings > Update now), kept next to
     config.toml in ieee-oui/.
  2. A copy the installer build downloaded (netinv/data/ieee-oui/), when the build could reach the IEEE.
  3. netaddr's bundled copy of MA-L and IAB (no MA-M / MA-S, and as old as the netaddr release).
A locally administered MAC (second hex digit 2, 6, A or E) isn't in any list: phones, tablets and Windows randomise
their Wi-Fi MAC per network ("private address"), and VMs/containers pick their own.
"""
from __future__ import annotations

import csv
import io
import logging
import threading
import time
import urllib.request
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)

FILES = {                       # file name -> (URL, hex digits of the prefix)
    "oui.csv": ("https://standards-oui.ieee.org/oui/oui.csv", 6),
    "mam.csv": ("https://standards-oui.ieee.org/oui28/mam.csv", 7),
    "oui36.csv": ("https://standards-oui.ieee.org/oui36/oui36.csv", 9),
    "iab.csv": ("https://standards-oui.ieee.org/iab/iab.csv", 9),
}
REFRESH_DAYS = 30
# the IEEE site turns away clients that don't look like a browser (HTTP 418)
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetInventory MAC maker lookup"
TIMEOUT = 60

_lock = threading.Lock()
_db: dict = {"tables": None, "source": None, "dated": None, "counts": {}, "error": None}


def norm_hex(mac: str | None) -> str:
    return "".join(c for c in str(mac or "").lower() if c in "0123456789abcdef")


def is_random(mac: str | None) -> bool:
    """Locally administered: not a maker's address (randomised Wi-Fi MAC, VM, container)."""
    h = norm_hex(mac)
    return len(h) >= 2 and bool(int(h[:2], 16) & 0x02)


def dirs() -> list[Path]:
    from .auth import data_dir
    return [data_dir() / "ieee-oui", Path(__file__).resolve().parent / "data" / "ieee-oui"]


def parse_csv(text: str, digits: int) -> dict[str, str]:
    """IEEE CSV: Registry,Assignment,Organization Name,Organization Address."""
    out = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3 or row[0] == "Registry":
            continue
        a = norm_hex(row[1])
        name = " ".join(row[2].split())
        if len(a) == digits and name:
            out[a] = name
    return out


def _load_dir(d: Path) -> tuple[dict, dict, float] | None:
    tables: dict[int, dict] = {}
    counts = {}
    newest = 0.0
    for fname, (_, digits) in FILES.items():
        p = d / fname
        if not p.exists():
            continue
        try:
            t = parse_csv(p.read_text(encoding="utf-8", errors="replace"), digits)
        except OSError:
            continue
        if t:
            tables.setdefault(digits, {}).update(t)
            counts[fname] = len(t)
            newest = max(newest, p.stat().st_mtime)
    if not tables.get(6):
        return None                                    # an MA-L list is the minimum
    return tables, counts, newest


def load(force: bool = False) -> None:
    with _lock:
        if _db["tables"] is not None and not force:
            return
        for i, d in enumerate(dirs()):
            got = _load_dir(d)
            if got:
                tables, counts, newest = got
                _db.update(tables=tables, counts=counts,
                           source="IEEE registry, downloaded by this server" if i == 0 else "IEEE registry, bundled with this build",
                           dated=datetime.fromtimestamp(newest, timezone.utc).replace(tzinfo=None))
                break
        else:
            _db.update(tables={}, counts={}, source="netaddr's bundled IEEE MA-L list (no MA-M / MA-S)", dated=None)
        lookup.cache_clear()


def _netaddr(h: str) -> str | None:
    try:
        from netaddr import EUI
        mac = ":".join(h[i:i + 2] for i in range(0, 12, 2))
        e = EUI(mac)
        try:
            return str(e.iab.registration().org).strip() or None
        except Exception:
            pass
        return str(e.oui.registration().org).strip() or None
    except Exception:
        return None


@lru_cache(maxsize=65536)
def lookup(mac: str | None) -> str | None:
    """The IEEE-registered owner of this MAC's block, as the IEEE spells it ("HP Inc.", "SHARP Corporation").
    Also takes a prefix of 6+ hex digits. None for a random (locally administered) MAC or an unregistered block."""
    h = norm_hex(mac)
    if len(h) < 6 or is_random(h):
        return None
    load()
    t = _db["tables"] or {}
    for digits in (9, 7, 6):
        name = t.get(digits, {}).get(h[:digits]) if len(h) >= digits else None
        if name and name.lower() != "ieee registration authority":
            return name
    if len(h) < 12:
        h = (h + "000000")[:12]
    name = _netaddr(h)
    return None if name and name.lower() == "ieee registration authority" else name


def status() -> dict:
    load()
    return {"source": _db["source"], "dated": _db["dated"].isoformat(sep=" ", timespec="minutes") if _db["dated"] else None,
            "counts": _db["counts"], "prefixes": sum(_db["counts"].values()), "error": _db["error"],
            "refresh_days": REFRESH_DAYS}


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/csv,*/*"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read().decode("utf-8", errors="replace")


def update(fetch=None) -> dict:
    """Download the IEEE lists into this server's ieee-oui/ folder. Keeps the old copy of any list that fails.
    fetch(url) -> text is a hook for tests."""
    fetch = fetch or _fetch
    d = dirs()[0]
    d.mkdir(parents=True, exist_ok=True)
    got, errs = {}, []
    for fname, (url, digits) in FILES.items():
        try:
            text = fetch(url)
            n = len(parse_csv(text, digits))
            if n < (1000 if digits == 6 else 10):
                raise ValueError(f"only {n} entries: not the IEEE list")
            tmp = d / (fname + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(d / fname)
            got[fname] = n
        except Exception as exc:
            errs.append(f"{fname}: {str(exc)[:150] or type(exc).__name__}")
    _db["error"] = "; ".join(errs) or None
    load(force=True)
    msg = (f"Downloaded {sum(got.values()):,} prefixes from the IEEE" if got else "Could not download from the IEEE") + \
        (f" ({'; '.join(errs)})" if errs else "")
    log.info("MAC maker list: %s", msg)
    return {"ok": bool(got), "message": msg, **status()}


def due() -> bool:
    """The server's own copy is missing or older than REFRESH_DAYS (failures retried after a day)."""
    p = dirs()[0] / "oui.csv"
    age = time.time() - (p.stat().st_mtime if p.exists() else 0)
    last_try = _db.get("last_try") or 0
    return age > REFRESH_DAYS * 86400 and time.time() - last_try > 86400


def tick() -> None:
    if not due():
        return
    _db["last_try"] = time.time()
    try:
        update()
    except Exception as exc:
        log.warning("MAC maker list update: %s", exc)
