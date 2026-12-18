"""Every MAC on the network, with its maker (IEEE registry, macvendor.py) and likely type (devtype.py).

refresh() rebuilds the mac_devices table from what the collectors already gathered:
  switch ports (port_map: where each MAC is plugged in, its LLDP/CDP kind), router/switch ARP tables, DHCP leases
  (IP and the name the device asked for), the wireless controller's clients, network devices (SNMP), the printers,
  the computers' own NICs and Intune's Wi-Fi / Ethernet MACs.
hunt() then checks the likely printers for a printer (printerscan: SNMP v2c/v1/public, IPP, Bonjour, JetDirect, web
page...) in the background: MACs of printer makers (Sharp, Lexmark, Ricoh...), HP MACs that aren't one of our PCs,
and devices whose name is a printer maker's default (NPIxxxxxx, BRNxxxx...). Each IP is checked at most every
HUNT_RECHECK_DAYS days, at most HUNT_BATCH at a time. Settings key printers:auto_mac ("0" turns it off).
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from . import devtype, macvendor
from .db import MacDevice, get_setting, utcnow

log = logging.getLogger(__name__)
EVERY_S = 600                 # rebuild at most this often
KEEP_DAYS = 90                # forget MACs not seen for this long
HUNT_MIN_PCT = 25             # printer-type % from which an address is checked for a printer
HUNT_RECHECK_DAYS = 7
HUNT_BATCH = 256
HUNT_EVERY_S = 3600
START_DELAY_S = 600           # no downloads or printer checks in the server's first 10 minutes
_state = {"started": time.time(), "last": 0.0, "hunt_last": 0.0, "hunt_key": None, "rows": None, "seconds": None, "error": None}
_lock = threading.Lock()


def _dt(v):
    if v is None or isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("T", " ")[:26])
    except ValueError:
        return None


def _later(a, b):
    a, b = _dt(a), _dt(b)
    return max(x for x in (a, b) if x) if (a or b) else None


def _earlier(a, b):
    a, b = _dt(a), _dt(b)
    return min(x for x in (a, b) if x) if (a or b) else None


def gather(db: Session) -> dict[str, dict]:
    """mac -> everything the collectors know about it."""
    from .printerid import norm_mac
    seen: dict[str, dict] = {}

    def row(mac):
        m = norm_mac(mac)
        if not m:
            return None
        return seen.setdefault(m, {"mac": m, "sources": set(), "hints": {}})

    def q(sql):
        try:
            return db.execute(text(sql)).mappings().all()
        except Exception as exc:                        # a table an older database lacks: skip that source
            db.rollback()
            log.debug("mac devices: %s", exc)
            return []

    for r in q("SELECT mac, ip, dhcp_ip, hostname, dhcp_name, matched_by, device_kind, switch_name, switch_ip, port, "
               "first_seen, last_seen FROM port_map"):
        x = row(r["mac"])
        if not x:
            continue
        x["sources"].add("switch")
        x["hints"]["wired"] = True
        x.update(switch_name=r["switch_name"], switch_ip=r["switch_ip"], switch_port=r["port"])
        x["ip"] = x.get("ip") or r["ip"] or r["dhcp_ip"]
        x["name"] = x.get("name") or r["dhcp_name"]
        if r["matched_by"] and r["hostname"]:
            x["computer"] = r["hostname"]
        if r["device_kind"] and r["device_kind"] != "computer":
            x["hints"]["lldp_kind"] = r["device_kind"]
        x["first_seen"] = _earlier(x.get("first_seen"), r["first_seen"])
        x["last_seen"] = _later(x.get("last_seen"), r["last_seen"])
    for r in q("SELECT mac, ip, MAX(last_seen) AS seen FROM arp_entries GROUP BY mac, ip ORDER BY MAX(last_seen)"):
        x = row(r["mac"])
        if x:
            x["sources"].add("arp")
            x["arp_ip"] = r["ip"]                       # the newest wins (ordered)
            x["last_seen"] = _later(x.get("last_seen"), r["seen"])
    for r in q("SELECT mac, ip, hostname, MAX(last_seen) AS seen FROM ip_sightings WHERE mac IS NOT NULL "
               "AND source LIKE 'dhcp:%' GROUP BY mac, ip, hostname ORDER BY MAX(last_seen)"):
        x = row(r["mac"])
        if x:
            x["sources"].add("dhcp")
            x["dhcp_ip"] = r["ip"]
            x["dhcp_name"] = r["hostname"] or x.get("dhcp_name")
            x["last_seen"] = _later(x.get("last_seen"), r["seen"])
    for r in q("SELECT mac, MAX(ip) AS ip, MAX(hostname) AS hostname, MAX(client_name) AS client_name, "
               "MIN(first_seen) AS first_seen, MAX(last_seen) AS seen FROM wifi_sightings GROUP BY mac"):
        x = row(r["mac"])
        if x:
            x["sources"].add("wifi")
            x["hints"].setdefault("wired", False)
            x["hints"]["wifi"] = True
            x["wifi_ip"] = r["ip"]
            x["wifi_name"] = r["client_name"]
            if r["hostname"]:
                x["computer"] = x.get("computer") or r["hostname"]
            x["first_seen"] = _earlier(x.get("first_seen"), r["first_seen"])
            x["last_seen"] = _later(x.get("last_seen"), r["seen"])
    for r in q("SELECT ip, mac, kind, sysname, last_polled FROM network_devices WHERE mac IS NOT NULL"):
        x = row(r["mac"])
        if x:
            x["sources"].add("snmp")
            x["nd_ip"] = r["ip"]
            x["name"] = r["sysname"] or x.get("name")
            x["hints"]["network_kind"] = r["kind"] or "network"
            if r["kind"] == "printer":
                x["hints"]["printer"] = True
            x["last_seen"] = _later(x.get("last_seen"), r["last_polled"])
    for r in q("SELECT n.mac, d.hostname, COALESCE(d.os_caption, d.ad_os) AS os FROM device_nics n "
               "JOIN devices d ON d.id = n.device_id"):
        m = norm_mac(r["mac"])
        if m in seen:                                   # only MACs seen on the network: a PC's NIC list isn't a sighting
            seen[m]["computer"] = r["hostname"]
            seen[m]["hints"]["os"] = r["os"]
    for r in q("SELECT i.wifi_mac, i.ethernet_mac, i.os, i.model, i.name, d.hostname FROM intune_devices i "
               "LEFT JOIN devices d ON d.id = i.device_id"):
        for mac in (r["wifi_mac"], r["ethernet_mac"]):
            m = norm_mac(mac)
            if m in seen:
                model = str(r["model"] or "")
                seen[m]["hints"]["intune_type"] = "iPad" if "ipad" in model.lower() else (r["os"] or model or "device")
                seen[m]["intune_name"] = r["name"]
                if r["hostname"]:
                    seen[m]["computer"] = r["hostname"]
    for x in seen.values():
        if x.get("computer"):
            x["hints"]["is_computer"] = True
        x["ip"] = x.get("nd_ip") or x.get("ip") or x.get("arp_ip") or x.get("dhcp_ip") or x.get("wifi_ip")
        x["name"] = x.get("computer") or x.get("name") or x.get("dhcp_name") or x.get("wifi_name") or x.get("intune_name")
    return seen


def refresh(db: Session) -> int:
    """Rebuild mac_devices. Returns the number of MACs."""
    with _lock:
        t0 = time.time()
        seen = gather(db)
        existing = {r.mac: r for r in db.scalars(select(MacDevice))}
        now = utcnow()
        for mac, x in seen.items():
            r = existing.get(mac)
            if r is None:
                r = MacDevice(mac=mac, first_seen=x.get("first_seen") or now)
                db.add(r)
            hints = dict(x["hints"])
            if r.probed and r.probe_result and r.probe_result.startswith("no printer") and not hints.get("printer"):
                hints["not_printer"] = True
            c = devtype.classify(mac, hostname=x.get("name"), hints=hints)
            r.ip, r.hostname = x.get("ip"), (x.get("name") or None)
            r.maker, r.oui_org = c["maker"], c["oui_org"]
            r.device_type, r.type_pct, r.why = c["type"], c["pct"], "; ".join(c["why"])[:2000]
            r.random_mac = c["random_mac"]
            r.switch_name, r.switch_ip, r.switch_port = x.get("switch_name"), x.get("switch_ip"), x.get("switch_port")
            r.sources = ",".join(sorted(x["sources"]))
            r.computer = x.get("computer")
            r.matched_computer = bool(x.get("computer"))
            r.first_seen = _earlier(r.first_seen, x.get("first_seen")) or r.first_seen
            r.last_seen = _later(r.last_seen, x.get("last_seen")) or r.last_seen or now
        cut = now - timedelta(days=KEEP_DAYS)
        for mac, r in existing.items():
            if mac not in seen and (r.last_seen is None or r.last_seen < cut):
                db.delete(r)
        db.commit()
        _state.update(last=time.time(), rows=len(seen), seconds=round(time.time() - t0, 2), error=None)
        return len(seen)


def status() -> dict:
    return {k: _state[k] for k in ("last", "rows", "seconds", "error", "hunt_last", "hunt_key")}


def hunt_ips(db: Session, limit: int = HUNT_BATCH) -> list[tuple[str, str]]:
    """(ip, mac) of likely printers that aren't printers yet and weren't checked recently."""
    have = {ip for (ip,) in db.execute(text("SELECT ip FROM network_devices WHERE kind = 'printer'"))}
    cut = utcnow() - timedelta(days=HUNT_RECHECK_DAYS)
    out, ips = [], set()
    rows = db.scalars(select(MacDevice).where(MacDevice.device_type == "printer", MacDevice.ip.isnot(None),
                                              MacDevice.matched_computer.isnot(True))
                      .order_by(MacDevice.type_pct.desc(), MacDevice.last_seen.desc()))
    for r in rows:
        if (r.type_pct or 0) < HUNT_MIN_PCT or r.ip in have or r.ip in ips or (r.probed and r.probed > cut):
            continue
        out.append((r.ip, r.mac))
        ips.add(r.ip)
        if len(out) >= limit:
            break
    return out


def hunt(db: Session, who: str = "automatic: printers by MAC maker", limit: int = HUNT_BATCH) -> dict:
    """Check likely printers for a printer now, in the background (shows under Scanning like Find printers)."""
    from . import devscan
    picks = hunt_ips(db, limit)
    if not picks:
        return {"ok": True, "started": False, "ips": [], "output": "No likely printers left to check."}
    now = utcnow()
    for ip, mac in picks:
        r = db.get(MacDevice, mac)
        if r:
            r.probed, r.probe_result = now, "checking..."
    db.commit()
    res = devscan.start(db, who, [ip for ip, _ in picks], add=True)
    _state.update(hunt_last=time.time(), hunt_key=res.get("key"))
    threading.Thread(target=_record, args=(res.get("key"), dict(picks)), daemon=True, name="mac-hunt-wait").start()
    return {**res, "started": True}


def _record(key: str | None, by_ip: dict[str, str]) -> None:
    """When the check finishes, note on each MAC whether a printer answered."""
    from . import devscan
    from .db import SessionLocal
    if not key:
        return
    for _ in range(720):                               # up to an hour
        st = devscan.status(key)
        if not st.get("running"):
            break
        time.sleep(5)
    results = st.get("results") or {}
    with SessionLocal() as db:
        for ip, mac in by_ip.items():
            r = db.get(MacDevice, mac)
            if not r:
                continue
            res = results.get(ip) or {}
            msg = str(res.get("message") or "")
            if res.get("ok"):
                r.probe_result = "printer found"
                r.device_type, r.type_pct = "printer", 99
            elif msg.startswith("no answer") or not msg:
                r.probe_result = "no printer answered (nothing replied)"
            else:
                r.probe_result = ("no printer answered: " + msg)[:255]
        db.commit()
        refresh(db)


def tick() -> None:
    """Scheduler: rebuild every EVERY_S, keep the IEEE list fresh, and check new likely printers every HUNT_EVERY_S."""
    from .db import SessionLocal
    now = time.time()
    settled = now - _state["started"] >= START_DELAY_S
    with SessionLocal() as db:
        if settled and get_setting(db, "macvendor:auto", "1") == "1" and macvendor.due():
            threading.Thread(target=macvendor.tick, daemon=True, name="ieee-oui").start()
        if now - _state["last"] >= EVERY_S:
            try:
                refresh(db)
            except Exception as exc:
                db.rollback()
                _state["error"] = str(exc)[:300]
                _state["last"] = now
                log.exception("mac devices refresh")
        if settled and get_setting(db, "printers:auto_mac", "1") == "1" and now - _state["hunt_last"] >= HUNT_EVERY_S:
            _state["hunt_last"] = now
            try:
                hunt(db)
            except ValueError as exc:                  # all already being scanned
                log.info("printer hunt: %s", exc)


def listing(db: Session, include_computers: bool = False, limit: int = 20000) -> list[dict]:
    qy = select(MacDevice)
    if not include_computers:
        qy = qy.where(MacDevice.matched_computer.isnot(True))
    out = []
    for r in db.scalars(qy.order_by(MacDevice.last_seen.desc()).limit(limit)):
        out.append({"mac": r.mac, "ip": r.ip, "hostname": r.hostname, "maker": r.maker, "oui_org": r.oui_org,
                    "type": r.device_type, "type_label": devtype.TYPES.get(r.device_type or "unknown", r.device_type),
                    "broad": devtype.BROAD.get(r.device_type or "unknown", r.device_type), "pct": r.type_pct, "why": r.why,
                    "random_mac": r.random_mac, "switch_name": r.switch_name, "switch_ip": r.switch_ip,
                    "switch_port": r.switch_port, "sources": r.sources, "computer": r.computer,
                    "first_seen": r.first_seen, "last_seen": r.last_seen, "probed": r.probed, "probe_result": r.probe_result})
    return out
