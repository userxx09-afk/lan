"""Network printers (Network tab > Printers): status, toner and other supplies, alerts, serial, and where they plug in.

Read over SNMP with the standard Printer-MIB (RFC 3805) and HOST-RESOURCES-MIB, which HP (JetDirect) and Sharp MFPs
both answer, as do most other makes. A device is a printer when it answers the Printer-MIB general table or supplies
table; that check runs on every SNMP poll (an IP-range scan with SNMP ticked, Scan now, or the printer poll below),
so printers inside a scanned range show up on their own. Printers outside every range are added by IP on the Printers
section and polled here every PRINTER_EVERY minutes (Settings key printers:every_min).

Status, worst first:
  error    jammed, no paper, door open, offline, toner out, a supply missing, output bin full, or the printer says down
  service  service requested, preventive maintenance overdue, a part at end of life (drum, fuser, maintenance kit)
           or a hardware failure alert
  warning  toner almost out, low paper, output nearly full, or another warning the printer raised
  ready    none of those (idle, printing or warming up is shown beside it)
A printer that stops answering keeps its last status, and the list shows "no response" with the error.

Toner: level / max capacity in %. Out at <= OUT_PCT, almost out at <= LOW_PCT. A level of -3 means "some left" (many
Sharp models report only that), shown as "OK" without a number; the printer's own low/no toner flags still count.
"""
from __future__ import annotations

import json
import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import NetworkDevice, Printer, get_setting, norm_mac, utcnow

log = logging.getLogger(__name__)

LOW_PCT, OUT_PCT = 10, 2
PRINTER_EVERY = 30                                  # minutes between polls of known printers

HR_DEVICE_TYPE = "1.3.6.1.2.1.25.3.2.1.2"
HR_DEVICE_DESCR = "1.3.6.1.2.1.25.3.2.1.3"
HR_DEVICE_STATUS = "1.3.6.1.2.1.25.3.2.1.5"          # 1 unknown 2 running 3 warning 4 testing 5 down
HR_PRINTER_STATUS = "1.3.6.1.2.1.25.3.5.1.1"         # 1 other 2 unknown 3 idle 4 printing 5 warmup
HR_PRINTER_ERRORS = "1.3.6.1.2.1.25.3.5.1.2"         # hrPrinterDetectedErrorState (BITS)
HR_TYPE_PRINTER = "1.3.6.1.2.1.25.3.1.5"
PRT_GENERAL_CONFIG = "1.3.6.1.2.1.43.5.1.1.1"        # any row here = the Printer-MIB is answered
PRT_PRINTER_NAME = "1.3.6.1.2.1.43.5.1.1.16"
PRT_SERIAL = "1.3.6.1.2.1.43.5.1.1.17"
PRT_LIFE_COUNT = "1.3.6.1.2.1.43.10.2.1.4"           # pages printed (impressions)
SUP = "1.3.6.1.2.1.43.11.1.1"                        # prtMarkerSuppliesEntry: .3 colorant .4 class .5 type .6 descr .8 max .9 level
COLORANT = "1.3.6.1.2.1.43.12.1.1.4"
DISPLAY = "1.3.6.1.2.1.43.16.5.1.2"
ALERT = "1.3.6.1.2.1.43.18.1.1"                      # prtAlertEntry: .2 severity .7 code .8 description
IF_PHYS = "1.3.6.1.2.1.2.2.1.6"
HP_SERIAL = "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3"       # HP's own serial number object, when prtGeneralSerialNumber is blank

# hrPrinterDetectedErrorState, bit 0 = top bit of the first octet
ERROR_BITS = ["Low paper", "No paper", "Low toner", "No toner", "Door open", "Jammed", "Offline", "Service requested",
              "Input tray missing", "Output tray missing", "Supply missing", "Output bin nearly full", "Output bin full",
              "Input tray empty", "Preventive maintenance overdue"]
BIT_ERROR = {"No paper", "No toner", "Door open", "Jammed", "Offline", "Input tray missing", "Output tray missing",
             "Supply missing", "Output bin full"}
BIT_SERVICE = {"Service requested", "Preventive maintenance overdue"}
BIT_WARNING = {"Low paper", "Low toner", "Output bin nearly full", "Input tray empty"}

SUPPLY_TYPES = {3: "toner", 4: "waste toner", 5: "ink", 6: "ink cartridge", 7: "ribbon", 8: "waste ink", 9: "drum",
                10: "developer", 11: "fuser oil", 15: "fuser", 18: "cleaner", 20: "transfer unit", 21: "toner cartridge",
                32: "staples"}
TONER_TYPES = {3, 5, 6, 7, 21}
PRINTER_STATE = {1: "other", 2: "unknown", 3: "idle", 4: "printing", 5: "warming up"}
# prtAlertCode values that are only news (power saver, warming up, door closed, powered up...), not a problem
ALERT_INFO = {4, 6, 7, 19, 20, 21, 23, 24, 25, 27, 502, 503, 504, 505, 506, 507}
ALERT_SERVICE = {10, 11, 29, 30, 31, 32, 33, 34, 35, 36, 37, 1001, 1002, 1111, 1112}
TONER_ALERTS = {1101, 1102, 1103, 1104, 1105, 1106}            # toner / ink empty or almost empty
SUPPLY_ALERTS = set(range(1107, 1115))                        # waste full, drum life over, developer empty
STATUS_RANK = {"ready": 0, "warning": 1, "service": 2, "error": 3}
COLORS = ("black", "cyan", "magenta", "yellow")


def _text(v) -> str:
    try:
        b = bytes(v) if hasattr(v, "asOctets") else None
    except Exception:
        b = None
    if b is not None:
        return b.decode("utf-8", "replace").replace("\x00", "").strip()
    try:
        return (v.prettyPrint() if hasattr(v, "prettyPrint") else str(v)).strip()
    except Exception:
        return str(v).strip()


def _int(v) -> int | None:
    try:
        return int(v)
    except Exception:
        return None


def error_bits(raw: bytes) -> list[str]:
    out = []
    for i, name in enumerate(ERROR_BITS):
        byte, bit = divmod(i, 8)
        if byte < len(raw) and raw[byte] & (0x80 >> bit):
            out.append(name)
    return out


def color_of(descr: str, colorant: str = "") -> str:
    for c in COLORS:
        if c in colorant.lower() or c in descr.lower():
            return c
    return ""


def supply(descr: str, kind_code: int | None, cls: int | None, level: int | None, maxcap: int | None,
           colorant: str = "") -> dict:
    """One supply with its % left and flag: out / low (consumables), full / almost full (waste receptacles)."""
    kind = SUPPLY_TYPES.get(kind_code or 0, "other")
    if kind == "other" and "toner" in descr.lower() and "waste" not in descr.lower():
        kind = "toner"
    pct = None
    if level is not None and maxcap and maxcap > 0 and level >= 0:
        pct = max(0, min(100, round(level * 100 / maxcap)))
    elif level is not None and level >= 0 and maxcap == -2 and level <= 100:
        pct = level                                     # max "unknown" but the level looks like a percentage
    receptacle = cls == 4 or kind.startswith("waste")
    flag = None
    if pct is not None:
        if pct <= OUT_PCT:
            flag = "full" if receptacle else "out"
        elif pct <= LOW_PCT:
            flag = "almost full" if receptacle else "low"
    return {"name": descr or kind, "kind": kind, "color": color_of(descr, colorant), "level": level, "max": maxcap,
            "pct": pct, "some_left": level == -3, "receptacle": receptacle, "flag": flag,
            "toner": (kind_code in TONER_TYPES or kind == "toner") and not receptacle}


def _label(s: dict) -> str:
    return (s["color"].capitalize() if s["color"] else s["name"]) or "Toner"


def evaluate(p: dict) -> dict:
    """Status, reasons and toner summary from what was read (see the module docstring for the rules)."""
    reasons: dict[str, list[str]] = {"error": [], "service": [], "warning": []}
    bits = p.get("errors") or []
    toners = [s for s in p.get("supplies") or [] if s["toner"]]
    toner_flagged = any(s["flag"] for s in toners)
    other_flagged = any(s["flag"] for s in p.get("supplies") or [] if not s["toner"])
    for b in bits:
        if toner_flagged and b in ("Low toner", "No toner"):
            continue                    # the colour named below says the same, more precisely
        if b in BIT_ERROR:
            reasons["error"].append(b)
        elif b in BIT_SERVICE:
            reasons["service"].append(b)
        elif b in BIT_WARNING:
            reasons["warning"].append(b)
    out = [_label(s) for s in toners if s["flag"] == "out"]
    low = [_label(s) for s in toners if s["flag"] == "low"]
    if out:
        reasons["error"].append(f"{', '.join(out)} toner out")
    if low:
        reasons["warning"].append(f"{', '.join(low)} toner almost out")
    for s in p.get("supplies") or []:
        if s["toner"] or not s["flag"]:
            continue
        what = s["name"]
        if s["flag"] in ("out", "full"):
            reasons["service"].append(f"{what}: replace ({s['flag']})")
        else:
            reasons["warning"].append(f"{what}: {s['flag']}")
    for a in p.get("alerts") or []:
        code, sev, txt = a.get("code"), a.get("severity"), (a.get("text") or "").strip()
        if code in ALERT_INFO or sev not in (3, 4, 5) or not txt:
            continue
        if (toner_flagged and code in TONER_ALERTS) or (other_flagged and code in SUPPLY_ALERTS):
            continue                    # already listed from the supply levels
        low_txt = txt.lower()
        if code in ALERT_SERVICE or "servic" in low_txt or "maintenance" in low_txt or "call " in low_txt:
            reasons["service"].append(txt)
        elif sev == 3:
            reasons["error"].append(txt)
        else:
            reasons["warning"].append(txt)
    hr = p.get("device_status")
    if hr == 5 and not reasons["error"]:
        reasons["error"].append("Printer reports it is down")
    if hr == 3 and not any(reasons.values()):
        reasons["warning"].append("Printer reports a warning" + (f": {p['display']}" if p.get("display") else ""))
    status = next((k for k in ("error", "service", "warning") if reasons[k]), "ready")
    detail = []
    for k in ("error", "service", "warning"):
        for r in reasons[k]:
            if r.lower() not in (x.lower() for x in detail):
                detail.append(r)
    pcts = [s["pct"] for s in toners if s["pct"] is not None]
    return {"status": status, "detail": "; ".join(detail), "toner_min_pct": min(pcts) if pcts else None,
            "toner_low": ", ".join(low) or None, "toner_out": ", ".join(out) or None}


# sysObjectID prefixes of printer makers' agents (enterprise numbers). HP's is narrowed to JetDirect / net-peripherals
# (1.3.6.1.4.1.11 alone is also HP's PCs and older switches).
PRINTER_OBJIDS = {
    "1.3.6.1.4.1.11.2.3.9": "HP", "1.3.6.1.4.1.2385": "Sharp", "1.3.6.1.4.1.367": "Ricoh", "1.3.6.1.4.1.1347": "Kyocera",
    "1.3.6.1.4.1.641": "Lexmark", "1.3.6.1.4.1.2435": "Brother", "1.3.6.1.4.1.1602": "Canon", "1.3.6.1.4.1.253": "Xerox",
    "1.3.6.1.4.1.18334": "Konica Minolta", "1.3.6.1.4.1.1248": "Epson", "1.3.6.1.4.1.10642": "Zebra",
    "1.3.6.1.4.1.1129": "Toshiba", "1.3.6.1.4.1.2001": "OKI", "1.3.6.1.4.1.236": "Samsung", "1.3.6.1.4.1.11.2.3.9.1": "HP",
}


def objid_vendor(objid: str) -> str | None:
    objid = (objid or "").strip()
    best = max((k for k in PRINTER_OBJIDS if objid == k or objid.startswith(k + ".")), key=len, default=None)
    return PRINTER_OBJIDS[best] if best else None


async def is_printer(s, sysinfo: dict | None = None) -> bool:
    """Answers the Printer-MIB (general or supplies table), or lists a printer in HOST-RESOURCES-MIB, or its agent
    is a printer maker's (sysObjectID). A Windows print server lists its queues in HOST-RESOURCES-MIB too but has no
    Printer-MIB, so a host whose sysDescr says Windows needs the Printer-MIB."""
    if await s.walk(PRT_GENERAL_CONFIG):
        return True
    if await s.walk(f"{SUP}.6"):
        return True
    if objid_vendor(str((sysinfo or {}).get("objid") or "")):
        return True
    descr = str((sysinfo or {}).get("descr") or "").lower()
    if "windows" in descr or ("linux" in descr and "printer" not in descr):
        return False
    types = [_text(v) for _, v in await s.walk(HR_DEVICE_TYPE)]
    return any(t.endswith(HR_TYPE_PRINTER) for t in types)


async def read(s) -> dict:
    """Everything the Printers section shows, from an open collectors.snmp.Snmp session."""
    types = {i: _text(v) for i, v in await s.walk(HR_DEVICE_TYPE)}
    descrs = {i: _text(v) for i, v in await s.walk(HR_DEVICE_DESCR)}
    hr_idx = next((i for i, t in types.items() if t.endswith(HR_TYPE_PRINTER)), None)
    hstat = {i: _int(v) for i, v in await s.walk(HR_DEVICE_STATUS)}
    pstat = {i: _int(v) for i, v in await s.walk(HR_PRINTER_STATUS)}
    perr = {i: v for i, v in await s.walk(HR_PRINTER_ERRORS)}
    if hr_idx is None:
        hr_idx = next(iter(pstat), next(iter(descrs), None))
    raw_err = b""
    if hr_idx in perr:
        try:
            raw_err = bytes(perr[hr_idx])
        except Exception:
            raw_err = b""
    first = lambda rows: next((_text(v) for _, v in rows if _text(v)), "")   # noqa: E731
    name = first(await s.walk(PRT_PRINTER_NAME))
    serial = first(await s.walk(PRT_SERIAL))
    if not serial:
        try:
            serial = first(await s.walk(HP_SERIAL))
        except Exception:
            serial = ""
    pages = next((n for _, v in await s.walk(PRT_LIFE_COUNT) if (n := _int(v)) is not None and n >= 0), None)

    cols = {c: {i: v for i, v in await s.walk(f"{SUP}.{c}")} for c in (3, 4, 5, 6, 8, 9)}
    colorants = {i: _text(v) for i, v in await s.walk(COLORANT)}
    supplies = []
    for idx in sorted(set(cols[6]) | set(cols[9])):
        ci = _int(cols[3].get(idx))
        supplies.append(supply(_text(cols[6].get(idx, "")), _int(cols[5].get(idx)), _int(cols[4].get(idx)),
                               _int(cols[9].get(idx)), _int(cols[8].get(idx)),
                               colorants.get((idx[0], ci), "") if ci and idx else ""))
    acols = {c: {i: v for i, v in await s.walk(f"{ALERT}.{c}")} for c in (2, 7, 8)}
    alerts = [{"severity": _int(acols[2].get(i)), "code": _int(acols[7].get(i)), "text": _text(acols[8].get(i, ""))}
              for i in sorted(set(acols[2]) | set(acols[8]))]
    display = " / ".join(t for _, v in await s.walk(DISPLAY) if (t := _text(v)))
    mac = None
    for _, v in await s.walk(IF_PHYS):
        try:
            b = bytes(v)
        except Exception:
            continue
        if len(b) == 6 and any(b) and b != b"\xff" * 6:
            mac = norm_mac(b.hex())
            break
    return {"name": name, "model": descrs.get(hr_idx) or "", "serial": serial, "device_status": hstat.get(hr_idx),
            "state": PRINTER_STATE.get(pstat.get(hr_idx) or 0), "errors": error_bits(raw_err), "supplies": supplies,
            "alerts": alerts, "display": display[:500], "page_count": pages, "mac": mac}


def vendor(sysdescr: str, model: str) -> str:
    d = f"{sysdescr} {model}".lower()
    for key, name in (("sharp", "Sharp"), ("hewlett", "HP"), ("jetdirect", "HP"), ("laserjet", "HP"), ("hp ", "HP"),
                      ("officejet", "HP"), ("xerox", "Xerox"), ("ricoh", "Ricoh"), ("canon", "Canon"), ("kyocera", "Kyocera"),
                      ("lexmark", "Lexmark"), ("brother", "Brother"), ("konica", "Konica Minolta"), ("epson", "Epson"),
                      ("toshiba", "Toshiba"), ("zebra", "Zebra")):
        if key in d or d.startswith(key.strip()):
            return name
    return "Other"


def store(db: Session, nd: NetworkDevice, data: dict) -> str:
    """Save a printer poll (called from collectors.snmp.store when the device answered as a printer)."""
    p = data["printer"]
    if nd.kind != "printer" and nd.ports:
        nd.ports.clear()            # polled as a switch before this version: its two ports are noise
    nd.kind = "printer"
    nd.mac = p.get("mac") or nd.mac
    nd.vendor = objid_vendor(str((data.get("sys") or {}).get("objid") or "")) or vendor(nd.sysdescr or "", p.get("model") or "")
    nd.poll_note = None
    db.flush()
    pr = printer_row(db, nd)
    ev = apply_status(pr, p, "snmp")
    pr.name = (p.get("name") or nd.sysname or "")[:255] or None
    pr.model = (p.get("model") or "")[:255] or None
    pr.serial = (p.get("serial") or "")[:128] or None
    pr.page_count = p.get("page_count")
    return f"{pr.name or nd.ip}: printer, {ev['status']}" + (f" ({ev['detail']})" if ev["detail"] else "")


def printer_row(db: Session, nd: NetworkDevice) -> Printer:
    pr = db.scalar(select(Printer).where(Printer.device_id == nd.id))
    if pr is None:
        pr = Printer(device_id=nd.id)
        db.add(pr)
    return pr


def apply_status(pr: Printer, p: dict, source: str) -> dict:
    """Status, toner, supplies and alerts from one status reading (SNMP Printer-MIB or IPP, same shape)."""
    now = utcnow()
    ev = evaluate(p)
    if pr.status != ev["status"]:
        pr.status_since = now
    pr.status, pr.status_detail, pr.state = ev["status"], ev["detail"] or None, p.get("state")
    pr.display = p.get("display") or None
    pr.toner_min_pct, pr.toner_low, pr.toner_out = ev["toner_min_pct"], ev["toner_low"], ev["toner_out"]
    pr.supplies = json.dumps(p.get("supplies") or [])
    pr.alerts = json.dumps([a for a in p.get("alerts") or [] if a.get("text")])
    pr.updated = now
    pr.status_source = source
    return ev


def apply_identity(db: Session, nd: NetworkDevice, pr: Printer, merged: dict) -> None:
    """Make, model, serial, MAC and name from every source's evidence (printerid.merge), where they are surer than
    what the printer's own status source left (an empty SNMP serial, a model only a print server driver named)."""
    f = merged.get("fields") or {}

    def good(k, pct=30):
        return f.get(k, {}).get("value") if f.get(k, {}).get("pct", 0) >= pct else None
    if good("vendor"):
        nd.vendor = good("vendor")
    if good("model") and (not pr.model or "snmp" not in f["model"]["sources"]):
        pr.model = str(good("model"))[:255]
    if good("serial", 20) and not pr.serial:
        pr.serial = str(good("serial"))[:128]
    if good("mac", 20):
        nd.mac = good("mac")
    if good("name", 20) and not pr.name:
        pr.name = str(good("name"))[:255]
    if good("location", 20) and not nd.location:
        nd.location = str(good("location"))[:255]
    pr.confidence = merged.get("printer_pct")
    pr.sources = json.dumps(merged.get("sources") or [])
    pr.identity = json.dumps(f, default=str)
    pr.ident = merged.get("ident")


# ------------------------------------------------------------------ polling printers outside the scanned IP ranges
def every_min(db: Session) -> int:
    try:
        return max(5, int(get_setting(db, "printers:every_min") or PRINTER_EVERY))
    except ValueError:
        return PRINTER_EVERY


_tried: dict[str, float] = {}      # IP -> when this poll last tried it (a printer that's off is retried once per interval)


def due(db: Session) -> list[str]:
    """Printers not polled for every_min minutes (by an IP-range scan, Scan now or this poll)."""
    import time
    mins = every_min(db)
    cut = utcnow() - timedelta(minutes=mins)
    return [nd.ip for nd in db.scalars(select(NetworkDevice).where(NetworkDevice.kind == "printer"))
            if (nd.last_polled is None or nd.last_polled < cut) and time.time() - _tried.get(nd.ip, 0) >= mins * 60]


def poll(db: Session, ips: list[str]) -> str:
    """Poll these printers now (scheduler): SNMP with the same credentials as Scan now, and IPP for status where SNMP
    doesn't answer (printerscan.scan, quick)."""
    import time
    from . import printerscan
    for ip in ips:
        _tried[ip] = time.time()
    res = printerscan.scan(db, ips, quick=True)
    ok = sum(1 for r in res.values() if r["ok"])
    return f"{ok} of {len(ips)} printers answered"


def summary(db: Session) -> dict:
    rows = list(db.scalars(select(Printer)))
    return {"printers": len(rows), "attention": sum(1 for p in rows if p.status and p.status != "ready")}


# ------------------------------------------------------------------ one row per printer, possible printers, finding
def group_rows(rows: list[dict]) -> list[dict]:
    """One row per printer: addresses with the same identity key (serial / UUID / MAC, printerid.ident) are one
    printer. The row kept is the one with a status source (SNMP, then IPP), then the most recently polled; the others'
    addresses are listed in other_ips."""
    groups: dict[str, list[dict]] = {}
    for r in rows:
        try:
            r["sources"] = json.loads(r.get("sources") or "[]") if isinstance(r.get("sources"), str) else (r.get("sources") or [])
        except ValueError:
            r["sources"] = []
        groups.setdefault(r.get("ident") or f"ip:{r['ip']}", []).append(r)
    out = []
    rank = {"snmp": 2, "ipp": 1}
    for g in groups.values():
        g.sort(key=lambda r: (rank.get(r.get("status_source") or "", 0), str(r.get("last_polled") or "")), reverse=True)
        top = dict(g[0])
        top["other_ips"] = [r["ip"] for r in g[1:]]
        top["sources"] = list(dict.fromkeys(s for r in g for s in r["sources"]))
        top["macs"] = [m for m in dict.fromkeys(r.get("mac") for r in g) if m]
        out.append(top)
    return out


def candidates(db: Session, limit: int = 500) -> list[dict]:
    """Devices that are probably printers but aren't on the list: a MAC whose OUI belongs to a maker that makes
    (almost) only printers, seen on a switch port, in an ARP table or a DHCP lease; and addresses a printer search
    saw printer hints at without reaching the bar. Each with its IP when one is known, so it can be checked."""
    from sqlalchemy import text as sql
    from . import printerid as pid
    have_ips = {ip for (ip,) in db.execute(sql("SELECT ip FROM network_devices WHERE kind = 'printer'"))}
    have_macs = {m for (m,) in db.execute(sql("SELECT mac FROM network_devices WHERE kind = 'printer' AND mac IS NOT NULL"))}
    seen: dict[str, dict] = {}

    def add(mac, ip, **kw):
        mac = pid.norm_mac(mac)
        if not mac or mac in have_macs or (ip and ip in have_ips):
            return
        org = pid.oui_vendor(mac)
        v = pid.canon_vendor(org)
        if not pid.printer_maker(v):
            return
        row = seen.setdefault(mac, {"mac": mac, "ip": None, "vendor": v, "oui_org": org, "switch_name": None,
                                    "switch_ip": None, "switch_port": None, "hostname": None, "seen": None, "why": f"MAC maker {org}"})
        for k, val in (("ip", ip), *kw.items()):
            if val and not row.get(k):
                row[k] = val
    for r in db.execute(sql("SELECT mac, ip, dhcp_ip, switch_name, switch_ip, port, hostname, dhcp_name, last_seen, matched_by "
                            "FROM port_map")).mappings():
        if r["matched_by"] and r["hostname"]:
            continue                                   # matched to one of our PCs
        add(r["mac"], r["ip"] or r["dhcp_ip"], switch_name=r["switch_name"], switch_ip=r["switch_ip"], switch_port=r["port"],
            hostname=r["dhcp_name"], seen=r["last_seen"])
    for r in db.execute(sql("SELECT mac, ip, MAX(last_seen) AS seen FROM arp_entries GROUP BY mac, ip")).mappings():
        add(r["mac"], r["ip"], seen=r["seen"])
    for r in db.execute(sql("SELECT mac, ip, hostname, MAX(last_seen) AS seen FROM ip_sightings WHERE mac IS NOT NULL "
                            "AND source LIKE 'dhcp:%' GROUP BY mac, ip, hostname")).mappings():
        add(r["mac"], r["ip"], hostname=r["hostname"], seen=r["seen"])
    # likely printers by maker + hostname + not one of our PCs (macdevices.py): HP printers, NPIxxxxxx names...
    try:
        for r in db.execute(sql("SELECT mac, ip, maker, oui_org, hostname, switch_name, switch_ip, switch_port, last_seen, "
                                "type_pct, why, probe_result FROM mac_devices WHERE device_type = 'printer' "
                                "AND (matched_computer IS NULL OR matched_computer = :f)"), {"f": False}).mappings():
            if r["mac"] in seen or r["mac"] in have_macs or (r["ip"] and r["ip"] in have_ips) or (r["type_pct"] or 0) < 25:
                continue
            seen[r["mac"]] = {"mac": r["mac"], "ip": r["ip"], "vendor": r["maker"], "oui_org": r["oui_org"],
                              "switch_name": r["switch_name"], "switch_ip": r["switch_ip"], "switch_port": r["switch_port"],
                              "hostname": r["hostname"], "seen": r["last_seen"],
                              "why": f"{r['type_pct']}% printer: {r['why']}" + (f" (last check: {r['probe_result']})" if r["probe_result"] else "")}
    except Exception:
        db.rollback()
    out = list(seen.values())
    # addresses a printer search saw printer hints at (an open 9100, a printer web page...) but didn't keep
    for e in db.execute(sql("SELECT ip, MAX(printer) AS p, MAX(seen) AS seen FROM printer_evidence GROUP BY ip")).mappings():
        if e["ip"] in have_ips or any(r["ip"] == e["ip"] for r in out) or (e["p"] or 0) < 20:
            continue
        from .printerscan import stored_evidence
        m = pid.merge(list(stored_evidence(db, e["ip"]).values()))
        if m["printer_pct"] < 20:
            continue
        out.append({"mac": m.get("mac"), "ip": e["ip"], "vendor": m.get("vendor"), "oui_org": None, "model": m.get("model"),
                    "switch_name": None, "switch_port": None, "hostname": m.get("name"), "seen": e["seen"],
                    "why": f"{m['printer_pct']}% printer: " + ", ".join(m.get("sources") or [])})
    out.sort(key=lambda r: (r.get("vendor") or "", r.get("ip") or "~"))
    return out[:limit]


def evidence(db: Session, ip: str) -> list[dict]:
    from .printerscan import stored_evidence
    from . import printerid as pid
    rows = []
    for src, e in sorted(stored_evidence(db, ip).items(), key=lambda kv: -(kv[1].get("printer") or 0)):
        rows.append({"source": src, "label": pid.SOURCE_LABEL.get(src, src), "printer": e.get("printer"),
                     "detail": e.get("detail"), "seen": e.get("seen"),
                     **{k: e.get(k) for k in ("vendor", "model", "serial", "mac", "name", "uuid", "location", "queues")}})
    return rows
