"""Printer discovery and identification (0.49): every probe against fake printers on 127.0.0.x, evidence merging and
confidence, dedupe of one printer at two addresses, find by MAC / model / maker, possible printers by MAC maker,
SNMPv1 / "public" fallback, discovery settings.
Run: python tests/test_printer_id.py (DATABASE_URL set, demo loaded)."""
import asyncio, json, logging, socket, struct, sys, threading, time
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from sqlalchemy import select
import netinv.main as m
from netinv import printerid as pid, printerprobe as pp, printerscan as ps
from netinv.collectors import snmp
from netinv.db import ArpEntry, NetworkDevice, Printer, PrinterEvidence, SessionLocal, utcnow

# ------------------------------------------------------------------ identification rules
assert pid.canon_vendor("Hewlett-Packard") == "HP" and pid.canon_vendor("HP Inc.") == "HP"
assert pid.canon_vendor("Hewlett Packard Enterprise") is None            # HPE makes switches, not printers
assert pid.canon_vendor("SHARP Corporation") == "Sharp" and pid.canon_vendor("bizhub C458") == "Konica Minolta"
assert pid.model_key("HP LaserJet Pro M404dn") == pid.model_key("LaserJet Pro M404-M405 PCL-6 (V3)") == "m404"
assert pid.model_key("SHARP MX-2651") == pid.model_key("MX-2651N PCL6") == "mx2651"
assert pid.clean_model("SHARP MX-2651") == "MX-2651" and pid.clean_model("Hewlett-Packard LaserJet M404") == "HP LaserJet M404"
assert pid.norm_serial("vnb3r-12345") == "VNB3R12345" and pid.norm_serial("0000") is None
assert pid.parse_device_id("MFG:HP;MDL:HP LaserJet Pro M404-M405;CLS:PRINTER;SN:VNB3R12345;") == {
    "mfg": "HP", "model": "HP LaserJet Pro M404-M405", "cls": "PRINTER", "serial": "VNB3R12345", "vendor": "HP"}
assert pid.model_in_text("<b>HP Color LaserJet MFP M479fdw</b>") == "HP Color LaserJet MFP M479fdw"
assert pid.model_in_text("220 SHARP MX-3071 Ver 01.05 FTP server.") == "MX-3071"
assert pid.oui_vendor("00:21:b7:00:00:01").startswith("LEXMARK") and pid.oui_vendor("02:00:00:00:00:01") is None
assert pid.printer_maker("Lexmark") and not pid.printer_maker("HP")
assert pid.looks_like_mac("00-21-B7") and pid.looks_like_mac("0021.b700.0001") and not pid.looks_like_mac("m404")

# confidence: independent hints add up; a lone weak hint isn't a printer
assert pid.merge([{"source": "ports", "printer": 25}])["printer_pct"] == 25
two = pid.merge([{"source": "ports", "printer": 25}, {"source": "snmp", "printer": 85}])
assert two["printer_pct"] == 89, two["printer_pct"]
# fields: a weighted vote; agreeing sources raise the field's confidence, a disagreeing one lowers it
ev = [{"source": "ipp", "printer": 70, "vendor": "HP", "model": "HP LaserJet Pro M404-M405", "serial": "VNB3R12345"},
      {"source": "snmp", "printer": 85, "vendor": "HP", "model": "HP LaserJet Pro M404dn", "serial": "VNB3R12345", "mac": "64:4e:d7:00:00:01"},
      {"source": "wmi", "printer": 55, "vendor": "HP", "model": "HP Universal Printing PCL 6"},
      {"source": "oui", "printer": 0, "vendor": "HP", "mac": "64:4e:d7:00:00:01"}]
mg = pid.merge(ev)
assert mg["vendor"] == "HP" and mg["serial"] == "VNB3R12345" and mg["mac"] == "64:4e:d7:00:00:01", mg
assert pid.model_key(mg["model"]) == "m404" and "wmi" not in mg["fields"]["model"]["sources"], mg["fields"]["model"]
assert mg["fields"]["model"]["others"] and mg["fields"]["model"]["pct"] < mg["fields"]["serial"]["pct"], mg["fields"]
assert mg["fields"]["serial"]["sources"] == ["ipp", "snmp"] and mg["fields"]["serial"]["pct"] >= 95
assert mg["ident"] == "sn:hp:VNB3R12345" and mg["printer_pct"] >= 95
assert pid.ident({"uuid": "urn:uuid:ABC-1"}) == "uuid:abc-1" and pid.ident({"mac": "00-21-B7-00-00-01"}) == "mac:00:21:b7:00:00:01"
row = {"vendor": "HP", "model": "HP LaserJet Pro M404dn", "serial": "VNB3R12345", "mac": "64:4e:d7:00:00:01", "ip": "10.1.1.5"}
for q in ("64:4E:D7", "644ed7000001", "644e.d700.0001", "m404", "M404-M405", "hp m404", "hewlett-packard", "vnb3r", "10.1.1.5"):
    assert pid.matches(q, row), q
for q in ("00:21:b7", "sharp", "m479"):
    assert not pid.matches(q, row), q

# ------------------------------------------------------------------ protocol parsers
def ipp_attr(tag, name, val):
    v = struct.pack(">i", val) if isinstance(val, int) else val.encode()
    n = name.encode()
    return bytes([tag]) + struct.pack(">H", len(n)) + n + struct.pack(">H", len(v)) + v


def ipp_response(serial="VNB3R12345", levels=(5, 60)):
    b = b"\x01\x01\x00\x00\x00\x00\x00\x01\x01" + ipp_attr(0x47, "attributes-charset", "utf-8") + b"\x04"
    b += ipp_attr(0x41, "printer-make-and-model", "HP LaserJet Pro M404-M405")
    b += ipp_attr(0x41, "printer-device-id", f"MFG:HP;MDL:HP LaserJet Pro M404-M405;CLS:PRINTER;SN:{serial};")
    b += ipp_attr(0x42, "printer-name", "HR-M404") + ipp_attr(0x41, "printer-location", "HR office")
    b += ipp_attr(0x45, "printer-uuid", "urn:uuid:5a1d2b3c-0000-1000-8000-644ed7000001")
    b += ipp_attr(0x23, "printer-state", 3) + ipp_attr(0x44, "printer-state-reasons", "toner-low-warning")
    b += ipp_attr(0x42, "marker-names", "Black Cartridge HP 58A") + ipp_attr(0x42, "", "Imaging Drum")
    b += ipp_attr(0x44, "marker-types", "toner-cartridge") + ipp_attr(0x44, "", "opc")
    b += ipp_attr(0x42, "marker-colors", "#000000") + ipp_attr(0x42, "", "none")
    b += ipp_attr(0x21, "marker-levels", levels[0]) + ipp_attr(0x21, "", levels[1])
    return b + b"\x03"


req = pp.ipp_request("ipp://x/ipp/print")
assert req[:4] == b"\x01\x01\x00\x0b" and b"printer-make-and-model" in req and req.endswith(b"\x03")
at = pp.ipp_parse(ipp_response())
assert at["printer-make-and-model"] == "HP LaserJet Pro M404-M405" and at["marker-levels"] == [5, 60] and at["printer-state"] == 3, at
st = pp.ipp_printer(at)
assert st["state"] == "idle" and st["errors"] == ["Low toner"] and st["serial"] == "VNB3R12345", st
assert [(s["color"], s["pct"], s["flag"], s["toner"]) for s in st["supplies"]] == [("black", 5, "low", True), ("", 60, None, False)], st["supplies"]
from netinv import printers as prm
assert prm.evaluate(st)["status"] == "warning" and prm.evaluate(st)["toner_low"] == "Black"

assert pp.pjl_parse('@PJL INFO ID\r\n"HP LaserJet M404"\r\n\x0c@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n') == {
    "model": "HP LaserJet M404", "display": "Ready", "code": 10001, "online": True}
assert pp.page_info("HTTP/1.1 200 OK\r\nServer: HP HTTP Server; HP LaserJet Pro M404dn", "<title> HP LaserJet &amp; co </title>") == {
    "server": "HP HTTP Server; HP LaserJet Pro M404dn", "title": "HP LaserJet & co"}
assert pp.strip_telnet(b"\xff\xfb\x01\xff\xfb\x03Xerox WorkCentre 7845\r\n") == b"Xerox WorkCentre 7845\r\n"
d = pp.upnp_description("<root><device><deviceType>urn:schemas-upnp-org:device:Printer:1</deviceType><manufacturer>Brother</manufacturer>"
                        "<modelName>HL-L6200DW</modelName><serialNumber>U12345</serialNumber><UDN>uuid:e3248000-80ce</UDN></device></root>")
assert d["manufacturer"] == "Brother" and d["model"] == "HL-L6200DW" and d["serial"] == "U12345", d


def dns_name(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\x00"


def mdns_response(inst="HR-M404 [64:4E:D7]"):
    full = f"{inst}._ipp._tcp.local"
    txt = b"".join(bytes([len(x)]) + x for x in (b"ty=HP LaserJet Pro M404dn", b"usb_MFG=HP", b"note=HR office",
                                                   b"UUID=5a1d2b3c-0000-1000-8000-644ed7000001"))
    recs = dns_name("_ipp._tcp.local") + struct.pack(">HHIH", 12, 1, 120, len(dns_name(full))) + dns_name(full)
    recs += dns_name(full) + struct.pack(">HHIH", 16, 0x8001, 120, len(txt)) + txt
    return struct.pack(">HHHHHH", 0, 0x8400, 0, 2, 0, 0) + recs


recs = pp.dns_parse(mdns_response())
assert recs[0]["type"] == 12 and recs[1]["data"]["ty"] == "HP LaserJet Pro M404dn", recs
me = pp.mdns_evidence("1.2.3.4", recs)
assert me["printer"] == 65 and me["model"] == "HP LaserJet Pro M404dn" and me["vendor"] == "HP" and me["location"] == "HR office", me
assert pp.dns_query(pp.MDNS_SERVICES)[4:6] == struct.pack(">H", len(pp.MDNS_SERVICES))

# ------------------------------------------------------------------ fake printers on 127.0.0.x (high ports)
loop = asyncio.new_event_loop()
servers = {}


async def ipp_h(r, w):
    head = await r.readuntil(b"\r\n\r\n")
    n = int([x for x in head.split(b"\r\n") if x.lower().startswith(b"content-length")][0].split(b":")[1])
    await r.readexactly(n)
    body = ipp_response(serial="VNB3R12345")
    w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    await w.drain(); w.close()


async def pjl_h(r, w):
    await r.read(200)
    w.write(b'@PJL INFO ID\r\n"HP LaserJet Pro M404dn"\r\n\x0c@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n\x0c')
    await w.drain(); w.close()


async def http_h(r, w):
    await r.readuntil(b"\r\n\r\n")
    w.write(b"HTTP/1.0 200 OK\r\nServer: HP HTTP Server; HP LaserJet Pro M404dn\r\n\r\n<html><title>HP LaserJet Pro M404dn  HR-M404</title></html>")
    await w.drain(); w.close()


async def ftp_h(r, w):
    w.write(b"220 HP LaserJet Pro M404dn FTP Server ready\r\n"); await w.drain(); w.close()


class SsdpMdns(asyncio.DatagramProtocol):
    def __init__(self, kind): self.kind = kind
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        if self.kind == "ssdp":
            self.t.sendto(f"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:Printer:1\r\nLOCATION: http://127.0.0.1:{servers['desc']}/desc.xml\r\n\r\n".encode(), addr)
        else:
            self.t.sendto(mdns_response(), addr)


async def desc_h(r, w):
    await r.readuntil(b"\r\n\r\n")
    w.write(b"HTTP/1.0 200 OK\r\n\r\n<root><device><deviceType>urn:schemas-upnp-org:device:Printer:1</deviceType><manufacturer>HP</manufacturer>"
            b"<modelName>HP LaserJet Pro M404dn</modelName><serialNumber>VNB3R12345</serialNumber><friendlyName>HR-M404</friendlyName></device></root>")
    await w.drain(); w.close()


async def start():
    for name, h in (("ipp", ipp_h), ("pjl", pjl_h), ("http", http_h), ("ftp", ftp_h), ("desc", desc_h)):
        srv = await asyncio.start_server(h, "0.0.0.0", 0)
        servers[name] = srv.sockets[0].getsockname()[1]
    for kind in ("ssdp", "mdns"):
        t, _ = await loop.create_datagram_endpoint(lambda k=kind: SsdpMdns(k), local_addr=("0.0.0.0", 0))
        servers[kind] = t.get_extra_info("sockname")[1]

loop.run_until_complete(start())
threading.Thread(target=loop.run_forever, daemon=True).start()
pp.REMAP.update({631: servers["ipp"], 9100: servers["pjl"], 80: servers["http"], 21: servers["ftp"],
                 1900: servers["ssdp"], 5353: servers["mdns"], 443: 1, 22: 1, 23: 1, 25: 1, 515: 1})

ev = asyncio.run(pp.probe("127.0.0.1"))
src = {e["source"]: e for e in ev}
assert set(src) >= {"ports", "ipp", "http", "ftp", "pjl", "ssdp", "mdns"}, src.keys()
assert src["ipp"]["serial"] == "VNB3R12345" and src["ipp"]["status"]["errors"] == ["Low toner"]
assert src["pjl"]["model"] == "HP LaserJet Pro M404dn" and src["http"]["vendor"] == "HP" and src["ftp"]["printer"] == 40
assert src["ssdp"]["printer"] == 60 and src["ssdp"]["serial"] == "VNB3R12345", src["ssdp"]
assert src["ports"]["detail"].startswith("open: 9100") and src["ports"]["printer"] == 36, src["ports"]
# a label printer (Zebra MAC) gets no PJL: it might print the text
ev2 = asyncio.run(pp.probe("127.0.0.1", prior=[{"source": "oui", "vendor": "Zebra", "printer": 30}]))
assert not any(e["source"] == "pjl" for e in ev2)
assert {e["source"] for e in asyncio.run(pp.probe("127.0.0.1", quick=True))} == {"ipp"}


# ------------------------------------------------------------------ the whole search, through the API
async def no_snmp(ip, cfg):
    calls.append((ip, cfg.get("version", "2c"), cfg.get("community"), cfg.get("printer_only")))
    raise TimeoutError("No SNMP response received before timeout")
calls = []
snmp.poll_device = no_snmp


def wait(c, key):
    n = key.split(":")[1]
    for _ in range(400):
        st = c.get(f"/api/network-devices/scan/{n}").json()
        if not st["running"]:
            return st
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


with TestClient(m.app) as c:
    c.post("/api/credentials", json={"name": "PRID snmp", "kind": "snmp2", "secret": "s3cret"})
    with SessionLocal() as db:
        for ip in ("127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.9"):
            db.query(PrinterEvidence).filter(PrinterEvidence.ip == ip).delete()
            db.query(ArpEntry).filter(ArpEntry.ip == ip).delete()
            nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == ip))
            if nd:
                db.delete(nd)
        db.add(ArpEntry(ip="127.0.0.1", mac="64:4e:d7:00:00:01", source="test", last_seen=utcnow()))
        db.add(ArpEntry(ip="127.0.0.9", mac="00:21:b7:00:00:09", source="test", last_seen=utcnow()))   # a Lexmark, unknown
        db.commit()
    st = c.get("/api/printers/settings").json()
    assert st["min_pct"] == 50 and "ipp" in st["sources"] and st["try_public"], st
    r = c.post("/api/printers/add", json={"targets": "127.0.0.1-2"}).json()
    res = wait(c, r["key"])
    assert "2 printers found at 2 addresses" in res["message"], res
    one = res["results"]["127.0.0.1"]["message"]
    assert "printer, warning" in one and "HP LaserJet Pro M404" in one and "sure it's a printer" in one, one
    # SNMP: every stored community over v2c, then the same over v1 (public is one of them already, so not tried
    # twice), all asking for a printer only
    mine = [x for x in calls if x[0] == "127.0.0.1"]
    vs = [v for _, v, _, _ in mine]
    pairs = [(v, cm) for _, v, cm, _ in mine]
    assert vs == sorted(vs, key=lambda v: v != "2c") and len(pairs) == len(set(pairs)), mine
    assert {cm for v, cm in pairs if v == "1"} == {cm for v, cm in pairs if v == "2c"} >= {"public", "s3cret"}, mine
    assert all(x[3] for x in mine)
    with SessionLocal() as db:
        nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == "127.0.0.1"))
        p = db.scalar(select(Printer).where(Printer.device_id == nd.id))
        assert nd.kind == "printer" and nd.vendor == "HP" and nd.mac == "64:4e:d7:00:00:01", (nd.vendor, nd.mac)
        assert p.status == "warning" and p.toner_low == "Black" and p.status_source == "ipp" and p.serial == "VNB3R12345"
        assert p.confidence >= 95 and p.ident == "sn:hp:VNB3R12345" and "ipp" in json.loads(p.sources), (p.confidence, p.ident)
        assert nd.location == "HR office" and p.name

    rows = c.get("/api/printers").json()["rows"]
    mine = [x for x in rows if x["ip"] in ("127.0.0.1", "127.0.0.2")]
    assert len(mine) == 1 and mine[0]["other_ips"] in (["127.0.0.2"], ["127.0.0.1"]), mine      # one printer, two addresses
    assert mine[0]["identity"]["serial"]["pct"] >= 90 and "pjl" in mine[0]["sources"], mine[0]["sources"]

    e = c.get("/api/printers/evidence", params={"ip": "127.0.0.1"}).json()
    got = {x["source"] for x in e["evidence"]}
    assert got >= {"ipp", "pjl", "http", "ftp", "ssdp", "mdns", "ports", "oui", "arp"} - {"arp"}, got
    assert e["merged"]["vendor"] == "HP" and e["merged"]["printer_pct"] >= 95

    # find by MAC (any format, or just its maker part), model family, maker, serial
    for q in ("64-4E-D7-00-00-01", "644ed7", "m404", "LaserJet M404-M405", "hp", "VNB3R"):
        f = c.get("/api/printers/find", params={"q": q}).json()
        assert any(x["ip"] in ("127.0.0.1", "127.0.0.2") for x in f["printers"]), (q, f)
        assert all(isinstance(x["other_ips"], list) for x in f["printers"])     # the page joins them
    f = c.get("/api/printers/find", params={"q": "00:21:b7"}).json()
    assert not f["printers"] and any(x["ip"] == "127.0.0.9" for x in f["others"]) and f["oui_org"].startswith("LEXMARK"), f
    assert c.get("/api/printers/find", params={"q": "x"}).status_code == 400
    cand = c.get("/api/printers/candidates").json()["rows"]
    assert any(x["ip"] == "127.0.0.9" and x["vendor"] == "Lexmark" for x in cand), cand
    assert not any(x["ip"] == "127.0.0.1" for x in cand)

    # settings: fewer sources, a higher bar; an address with only an open 9100 isn't a printer
    s = c.post("/api/printers/settings", json={"min_pct": 90, "sources": ["ipp", "http"], "print_servers": "", "try_public": False}).json()
    assert s["min_pct"] == 90 and s["sources"] == ["http", "ipp"] and not s["try_public"]
    calls.clear()
    with SessionLocal() as db:
        out = ps.scan(db, ["127.0.0.1"])
    assert not calls and out["127.0.0.1"]["printer"], out                 # SNMP off: not tried
    pp.REMAP.update({631: 1, 80: 1})
    with SessionLocal() as db:
        out = ps.scan(db, ["127.0.0.3"])
    assert not out["127.0.0.3"]["printer"] and "not a printer" in out["127.0.0.3"]["message"], out
    assert c.post("/api/printers/settings", json={"min_pct": 50, "sources": [], "print_servers": ""}).status_code == 400
    c.post("/api/printers/settings", json={"min_pct": 50, "sources": list(ps.ALL_SOURCES), "print_servers": "", "try_public": True})

    # the WMI print-queue evidence names the model by its driver
    w = pp.wmi_evidence([{"ip": "10.9.9.9", "server": "PRT01", "name": "HR-M404", "share": "HR-M404",
                          "driver": "HP Universal Printing PCL 6", "location": "HR"},
                         {"ip": "10.9.9.9", "server": "PRT01", "name": "HR-M404 (PS)", "driver": "HP LaserJet Pro M404-M405 PCL-6 (V3)"}])
    assert w["10.9.9.9"]["model"] == "HP LaserJet Pro M404-M405 PCL-6 (V3)" and w["10.9.9.9"]["queues"][0] == "\\\\PRT01\\HR-M404", w
    assert 'id="prfind"' in c.get("/").text
print("printer identification OK")
