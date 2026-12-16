"""Find and identify printers at a set of addresses, using every source (see printerprobe.py and printerid.py).

Used by Printers > Find printers (an IP, range or subnet), by IP-range scans with "Printers" ticked, and by the
printer poll (quick: SNMP + IPP only, then the full set when neither answers).

Per address:
  1. SNMP, with each SNMP credential that applies to the address (as Scan now), then the same communities over
     SNMPv1, then "public" (v2c and v1) unless Settings turns that off: many printers answer only v1 or keep the
     default community while the switches use another one. Printer timeout PRINTER_SNMP_TIMEOUT s (printers that
     are asleep answer slowly).
  2. The other probes (printerprobe.probe), and the multicast Bonjour browse and print-server WMI queues once per run.
  3. The MAC: the printer's own (SNMP ifPhysAddress), this server's ARP cache, the switches' and routers' ARP tables,
     DHCP leases. Its OUI names the NIC maker.
  4. printerid.merge(): confidence that it is a printer, and the make, model, serial, MAC and name with theirs.
A printer is kept when SNMP reads its Printer-MIB, or the merged confidence reaches printers:min_pct (MIN_PCT).
Status and toner come from SNMP, else IPP. Every source's evidence is saved (printer_evidence) and shown on the
printer, so you can see who said what.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import printerid as pid
from . import printerprobe as probe
from .config import settings
from .db import ArpEntry, IpSighting, NetworkDevice, PrinterEvidence, ScanTarget, get_setting, utcnow

log = logging.getLogger(__name__)

MIN_PCT = 50                      # merged confidence at which an address without the Printer-MIB is kept as a printer
PRINTER_SNMP_TIMEOUT = 4
EVIDENCE_DAYS = 30                # older evidence no longer counts
ALL_SOURCES = ("snmp", "ipp", "mdns", "pjl", "http", "https", "ssdp", "ssh", "telnet", "ftp", "smtp", "wmi")
PARALLEL = 32


def opts(db: Session) -> dict:
    def g(k, d):
        v = get_setting(db, f"printers:{k}")
        return d if v in (None, "") else v
    try:
        min_pct = max(10, min(100, int(g("min_pct", MIN_PCT))))
    except ValueError:
        min_pct = MIN_PCT
    srcs = {s for s in str(g("sources", ",".join(ALL_SOURCES))).split(",") if s in ALL_SOURCES}
    servers = [s.strip() for s in str(g("print_servers", "")).replace(";", ",").replace("\n", ",").split(",") if s.strip()]
    return {"min_pct": min_pct, "sources": srcs, "print_servers": servers, "try_public": str(g("try_public", "1")) == "1"}


def snmp_creds(db: Session, ip: str, targets, try_public: bool) -> list[dict]:
    from . import devscan
    base = devscan._creds(db, ip, targets)
    out, seen = [], set()

    def add(c):
        k = (c.get("version", "2c"), c.get("community"), c.get("v3_user"))
        if k not in seen:
            seen.add(k)
            out.append(c)
    for c in base:
        add(c)
    for c in base:
        if str(c.get("version", "2c")) != "3":
            community = c.get("community") or settings.snmp.get("community")
            if community:
                add({**c, "version": "1", "community": community})
    if try_public:
        add({"version": "2c", "community": "public"})
        add({"version": "1", "community": "public"})
    return out


async def _snmp(ip: str, creds: list[dict]) -> tuple[dict | None, str]:
    from .collectors import snmp
    tried = []
    last = ""
    for cred in creds:
        v = str(cred.get("version", "2c"))
        tried.append("v" + v)
        try:
            data = await snmp.poll_device(ip, {**settings.snmp, "timeout": PRINTER_SNMP_TIMEOUT, "retries": 1,
                                               "max_rep": 10, **cred, "printer_only": True})
            data["_via"] = f"v{v}"
            return data, f"SNMP v{v} answered"
        except Exception as exc:
            last = str(exc) or type(exc).__name__
    if not creds:
        return None, "SNMP: no credential to try"
    counts = {t: tried.count(t) for t in dict.fromkeys(tried)}
    return None, f"SNMP: no answer ({', '.join(f'{k} x{n}' if n > 1 else k for k, n in counts.items())}; last: {last[:120]})"


def snmp_evidence(ip: str, data: dict) -> dict:
    from . import printers
    sysd = data.get("sys") or {}
    descr = str(sysd.get("descr") or "")
    p = data.get("printer")
    model = (p or {}).get("model") or pid.model_in_text(descr)
    vendor = printers.objid_vendor(str(sysd.get("objid") or "")) or pid.canon_vendor(f"{descr} {model or ''}")
    if p:
        return {"source": "snmp", "ip": ip, "printer": 85, "vendor": vendor, "model": model, "serial": p.get("serial"),
                "mac": p.get("mac"), "name": p.get("name") or sysd.get("name"), "location": sysd.get("location") or None,
                "detail": f"SNMP {data.get('_via', '')} Printer-MIB: {model or descr[:60]}".replace("  ", " ")}
    words = pid.printer_words(descr)
    return {"source": "snmp", "ip": ip, "printer": 40 if words or printers.objid_vendor(str(sysd.get("objid") or "")) else 0,
            "vendor": vendor, "model": model, "name": sysd.get("name") or None,
            "detail": f"SNMP answers ({descr[:80]}) but has no Printer-MIB"}


def known_macs(db: Session, ips: list[str]) -> dict[str, str]:
    """IP -> MAC from what the database already knows: the device's own, switch/router ARP tables, DHCP leases."""
    out: dict[str, str] = {}
    if len(ips) > 4096:
        return out
    for ip, mac in db.execute(select(IpSighting.ip, IpSighting.mac).where(IpSighting.ip.in_(ips), IpSighting.mac.isnot(None))
                              .order_by(IpSighting.last_seen)):
        out[ip] = mac
    for ip, mac in db.execute(select(ArpEntry.ip, ArpEntry.mac).where(ArpEntry.ip.in_(ips)).order_by(ArpEntry.last_seen)):
        out[ip] = mac
    for ip, mac in db.execute(select(NetworkDevice.ip, NetworkDevice.mac).where(NetworkDevice.ip.in_(ips), NetworkDevice.mac.isnot(None))):
        out[ip] = mac
    return out


def stored_evidence(db: Session, ip: str) -> dict[str, dict]:
    cut = utcnow() - timedelta(days=EVIDENCE_DAYS)
    out = {}
    for e in db.scalars(select(PrinterEvidence).where(PrinterEvidence.ip == ip)):
        if e.seen and e.seen >= cut:
            try:
                out[e.source] = {**json.loads(e.data or "{}"), "source": e.source, "ip": ip, "printer": e.printer or 0,
                                 "seen": e.seen.isoformat(sep=" ", timespec="minutes")}
            except ValueError:
                pass
    return out


def save_evidence(db: Session, ip: str, ev: list[dict]) -> None:
    now = utcnow()
    for e in ev:
        src = e.get("source")
        if not src:
            continue
        row = db.scalar(select(PrinterEvidence).where(PrinterEvidence.ip == ip, PrinterEvidence.source == src))
        if row is None:
            row = PrinterEvidence(ip=ip, source=src)
            db.add(row)
        row.printer = int(e.get("printer") or 0)
        row.data = json.dumps({k: v for k, v in e.items() if k not in ("source", "ip", "printer", "status", "seen") and v not in (None, "")},
                              default=str)[:20000]
        row.seen = now


async def _gather(ips: list[str], creds: dict[str, list[dict]], o: dict, quick: bool, prog=None) -> tuple[dict, dict]:
    sem = asyncio.Semaphore(PARALLEL)
    srcs = o["sources"]

    async def one(ip):
        async with sem:
            if prog and prog.stop.is_set():
                return ip, None, "cancelled", []
            if prog:
                prog.host_start(ip)
            snmp_task = _snmp(ip, creds[ip]) if ip in creds else asyncio.sleep(0, (None, ""))
            data, sdiag = await snmp_task
            pre = [snmp_evidence(ip, data)] if data else []
            ev = await probe.probe(ip, pre, quick=quick, sources=srcs)
            if quick and not data and not any(e["source"] == "ipp" for e in ev):
                ev = await probe.probe(ip, pre, quick=False, sources=srcs)    # neither answered: look harder
            if prog:
                prog.host_end(ip, bool(data or ev), None if (data or ev) else sdiag)
            return ip, data, sdiag, pre + ev

    async def browse():
        return await probe.browse() if ("mdns" in srcs and not quick) else {}
    res, mdns = await asyncio.gather(asyncio.gather(*(one(ip) for ip in ips)), browse())
    return {ip: (data, diag, ev) for ip, data, diag, ev in res}, mdns


def scan(db: Session, ips: list[str], quick: bool = False, prog=None, snmp_skip: set[str] | None = None) -> dict[str, dict]:
    """Probe these addresses, keep the printers. Returns {ip: {"ok", "printer", "message", "merged"}}."""
    from . import printers
    from .collectors import snmp
    o = opts(db)
    targets = list(db.scalars(select(ScanTarget).order_by(ScanTarget.id)))
    creds = {ip: snmp_creds(db, ip, targets, o["try_public"]) for ip in ips if ip not in (snmp_skip or ())} \
        if "snmp" in o["sources"] else {}
    got, mdns = asyncio.run(_gather(ips, creds, o, quick, prog))
    wmi: dict[str, dict] = {}
    wmi_err: list[str] = []
    if o["print_servers"] and "wmi" in o["sources"] and not quick:
        from .scanning import winrm_cfg
        cfg = winrm_cfg(db)
        if cfg:
            rows, wmi_err = probe.wmi_queues(o["print_servers"], cfg)
            wmi = probe.wmi_evidence(rows)
        else:
            wmi_err = ["no Windows credential for the print servers (Settings > Credentials)"]
    macs = known_macs(db, ips)
    macs.update(probe.local_arp())
    out: dict[str, dict] = {}
    for ip in ips:
        data, sdiag, ev = got.get(ip, (None, "", []))
        if sdiag == "cancelled":
            out[ip] = {"ok": False, "printer": False, "message": "Cancelled before it started"}
            continue
        ev = list(ev)
        if ip in mdns and not any(e["source"] == "mdns" for e in ev):
            ev.append(mdns[ip])
        if ip in wmi:
            ev.append(wmi[ip])
        mac = pid.norm_mac(next((e.get("mac") for e in ev if e.get("mac")), None) or macs.get(ip))
        if mac and not any(e.get("mac") for e in ev):
            ev.append({"source": "arp", "ip": ip, "mac": mac, "printer": 0, "detail": f"MAC {mac} from the ARP / DHCP tables"})
        if mac and (oe := pid.oui_evidence(mac, ip)):
            ev.append(oe)
        fresh = {e["source"]: e for e in ev}
        nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == ip))
        known_printer = bool(nd and nd.kind == "printer")
        all_ev = {**(stored_evidence(db, ip) if (known_printer or fresh) else {}), **fresh}
        merged = pid.merge(list(all_ev.values()))
        answered = bool(data) or any(e["source"] not in ("arp", "oui") for e in ev)
        is_printer = bool(data and data.get("printer")) or merged["printer_pct"] >= o["min_pct"] and answered
        diag = [sdiag] + [e.get("detail") for e in ev if e.get("detail") and e["source"] != "snmp"]
        if not answered:
            msg = "no answer: " + "; ".join(d for d in diag if d)
            if nd and known_printer:
                nd.poll_error = msg[:2000]
                db.commit()
            out[ip] = {"ok": False, "printer": known_printer, "message": msg, "merged": merged}
            continue
        if not is_printer:
            line = f"not a printer ({merged['printer_pct']}% sure it is; printers are kept from {o['min_pct']}%)"
            if merged["printer_pct"] >= 20:
                save_evidence(db, ip, ev)           # a possible printer: show what was seen if the user looks it up
                db.commit()
            out[ip] = {"ok": bool(data), "printer": False, "message": f"{line}. " + "; ".join(d for d in diag if d)[:600],
                       "merged": merged}
            continue
        try:
            if data and data.get("printer"):
                line = snmp.store(db, ip, data, settings.snmp.get("uplink_mac_threshold", 6))
                nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == ip))
                pr = printers.printer_row(db, nd)
            else:
                nd = nd or NetworkDevice(ip=ip)
                db.add(nd)
                if nd.kind != "printer" and nd.ports:
                    nd.ports.clear()
                nd.kind = "printer"
                nd.sysname = nd.sysname or merged.get("name")
                nd.last_polled, nd.poll_error, nd.poll_note = utcnow(), None, None
                db.flush()
                pr = printers.printer_row(db, nd)
                ipp = next((e for e in ev if e["source"] == "ipp" and e.get("status")), None)
                if ipp:
                    printers.apply_status(pr, ipp["status"], "ipp")
                elif fresh.get("pjl", {}).get("display"):
                    pr.display, pr.updated = fresh["pjl"]["display"], utcnow()
                    pr.status_source = pr.status_source or "pjl"
                else:
                    pr.updated = utcnow()
                line = f"{merged.get('name') or ip}: printer, {pr.status or 'status not reported'}"
            printers.apply_identity(db, nd, pr, merged)
            if not pr.name:
                pr.name = (nd.sysname or "")[:255] or None
            save_evidence(db, ip, ev)
            db.commit()
            out[ip] = {"ok": True, "printer": True, "merged": merged,
                       "message": f"{line}. {pid.describe(merged)}"}
        except Exception as exc:
            db.rollback()
            log.exception("printer scan %s", ip)
            out[ip] = {"ok": False, "printer": False, "message": f"answered, but saving failed: {exc}", "merged": merged}
    if wmi_err:
        for ip in out:
            out[ip]["wmi_errors"] = wmi_err
    return out
