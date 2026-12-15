"""Printers on the Network tab (0.48): Printer-MIB status, toner and alerts; add by IP; dashboard alerts.
SNMP is faked at the walk level, so printers.read() parses real pysnmp values.
Run: python tests/test_printers.py (DATABASE_URL set, demo loaded)."""
import asyncio, logging, sys, time
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from pysnmp.proto.rfc1902 import Integer32, ObjectIdentifier, OctetString
from sqlalchemy import select
import netinv.main as m
from netinv import printers as pr
from netinv.collectors import snmp
from netinv.db import NetworkDevice, Printer, SessionLocal

# --- rules
assert pr.error_bits(bytes([0x04, 0x00])) == ["Jammed"]
assert pr.error_bits(bytes([0x01, 0x80])) == ["Service requested", "Input tray missing"]
assert pr.error_bits(b"") == []
s = pr.supply("Cyan Toner", 21, 3, 8, 100)
assert s["pct"] == 8 and s["flag"] == "low" and s["toner"] and s["color"] == "cyan", s
assert pr.supply("Black Toner", 3, 3, 1, 100)["flag"] == "out"
assert pr.supply("Black Toner", 3, 3, -3, 100)["some_left"] and pr.supply("Black Toner", 3, 3, -3, 100)["flag"] is None
assert pr.supply("Toner Collection Unit", 4, 4, 5, 100)["flag"] == "almost full"   # receptacle: level = room left
assert not pr.supply("Waste Toner", 4, 4, 5, 100)["toner"]
assert pr.supply("Black", 21, 3, 4000, 20000)["pct"] == 20
ev = pr.evaluate({"errors": ["Low toner"], "supplies": [pr.supply("Black Toner", 21, 3, 5, 100)], "alerts": [
    {"severity": 4, "code": 1104, "text": "Toner low"}, {"severity": 1, "code": 23, "text": "Sleep mode"}]})
assert ev["status"] == "warning" and ev["detail"] == "Black toner almost out" and ev["toner_low"] == "Black", ev
ev = pr.evaluate({"errors": ["Jammed", "Service requested"], "supplies": [], "alerts": []})
assert ev["status"] == "error" and ev["detail"] == "Jammed; Service requested", ev
ev = pr.evaluate({"errors": [], "supplies": [pr.supply("Drum Unit", 9, 3, 0, 100)], "alerts": []})
assert ev["status"] == "service" and "Drum Unit" in ev["detail"], ev
ev = pr.evaluate({"errors": [], "supplies": [], "alerts": [{"severity": 4, "code": 11, "text": "Maintenance kit end of life"}]})
assert ev["status"] == "service", ev
assert pr.evaluate({"errors": [], "supplies": [], "alerts": [], "device_status": 2})["status"] == "ready"
assert pr.evaluate({"errors": [], "supplies": [], "alerts": [], "device_status": 5})["status"] == "error"
assert pr.vendor("SHARP MX-3071", "") == "Sharp" and pr.vendor("HP ETHERNET MULTI-ENVIRONMENT", "") == "HP"

# --- a fake Sharp MFP, at the walk level
O = lambda x: OctetString(x.encode() if isinstance(x, str) else x)  # noqa: E731
SHARP = {
    pr.PRT_GENERAL_CONFIG: [((1,), Integer32(3))],
    pr.HR_DEVICE_TYPE: [((1,), ObjectIdentifier("1.3.6.1.2.1.25.3.1.5"))],
    pr.HR_DEVICE_DESCR: [((1,), O("SHARP MX-2651"))],
    pr.HR_DEVICE_STATUS: [((1,), Integer32(3))],
    pr.HR_PRINTER_STATUS: [((1,), Integer32(3))],
    pr.HR_PRINTER_ERRORS: [((1,), O(bytes([0x20, 0x00])))],          # low toner
    pr.PRT_PRINTER_NAME: [((1,), O(""))],
    pr.PRT_SERIAL: [((1,), O("MX2651-12345"))],
    pr.PRT_LIFE_COUNT: [((1, 1), Integer32(123456))],
    f"{pr.SUP}.3": [((1, i), Integer32(i)) for i in (1, 2)],
    f"{pr.SUP}.4": [((1, 1), Integer32(3)), ((1, 2), Integer32(3)), ((1, 3), Integer32(4))],
    f"{pr.SUP}.5": [((1, 1), Integer32(3)), ((1, 2), Integer32(3)), ((1, 3), Integer32(4))],
    f"{pr.SUP}.6": [((1, 1), O("Toner (K)")), ((1, 2), O("Toner (C)")), ((1, 3), O("Waste Toner Box"))],
    f"{pr.SUP}.8": [((1, i), Integer32(100)) for i in (1, 2, 3)],
    f"{pr.SUP}.9": [((1, 1), Integer32(40)), ((1, 2), Integer32(6)), ((1, 3), Integer32(90))],
    pr.COLORANT: [((1, 1), O("black")), ((1, 2), O("cyan"))],
    f"{pr.ALERT}.2": [((1, 5), Integer32(4))], f"{pr.ALERT}.7": [((1, 5), Integer32(1104))],
    f"{pr.ALERT}.8": [((1, 5), O("Toner low (C)"))],
    pr.DISPLAY: [((1, 1), O("Toner Low"))],
    pr.IF_PHYS: [((1,), O(b"")), ((2,), O(bytes.fromhex("001ba9112233")))],
}


class FakeSnmp:
    def __init__(self, table): self.t, self.errors = table, []
    async def walk(self, oid, vlan=None): return self.t.get(oid, [])


p = asyncio.run(pr.read(FakeSnmp(SHARP)))
assert asyncio.run(pr.is_printer(FakeSnmp(SHARP))) and not asyncio.run(pr.is_printer(FakeSnmp({})))
assert p["model"] == "SHARP MX-2651" and p["serial"] == "MX2651-12345" and p["page_count"] == 123456, p
assert p["mac"] == "00:1b:a9:11:22:33" and p["state"] == "idle" and p["errors"] == ["Low toner"], p
assert [(x["color"], x["pct"], x["flag"]) for x in p["supplies"]] == [("black", 40, None), ("cyan", 6, "low"), ("", 90, None)], p["supplies"]
assert p["alerts"] == [{"severity": 4, "code": 1104, "text": "Toner low (C)"}] and p["display"] == "Toner Low"

day = 8_640_000


async def fake_poll(ip, cfg):
    if ip == "10.77.0.9":
        raise TimeoutError("No SNMP response received before timeout")
    sysd = {"name": f"prn-{ip.rsplit('.', 1)[1]}", "descr": "SHARP MX-2651", "location": "Lab", "uptime": str(day)}
    if ip == "10.77.0.8":       # answers SNMP but is a switch, not a printer
        return dict(sys={**sysd, "descr": "Cisco IOS"}, names={1: "Gi1"}, aliases={}, speeds={}, oper={}, admin={},
                    last_change={}, arp=[], port_vlan={}, fdb=[], neighbors={})
    return dict(sys=sysd, printer=await pr.read(FakeSnmp(SHARP)), names={}, aliases={}, speeds={}, oper={}, admin={},
                last_change={}, fdb=[], neighbors={}, arp=[], port_vlan={})
snmp.poll_device = fake_poll


def wait(c, key):
    n = key.split(":")[1]
    for _ in range(200):
        st = c.get(f"/api/network-devices/scan/{n}").json()
        if not st["running"]:
            return st
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


with TestClient(m.app) as c:
    c.post("/api/credentials", json={"name": "PR snmp", "kind": "snmp2", "secret": "public"})
    assert c.post("/api/printers/add", json={"targets": "nope"}).status_code == 400
    assert c.post("/api/printers/add", json={"targets": "10.0.0.0/20"}).status_code == 400     # too many
    r = c.post("/api/printers/add", json={"targets": "10.77.0.7-9"}).json()
    st = wait(c, r["key"])
    assert "1 printer found at 3 addresses" in st["message"], st
    assert "not a printer" in st["results"]["10.77.0.8"]["message"], st
    with SessionLocal() as db:
        nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == "10.77.0.7"))
        assert nd.kind == "printer" and nd.vendor == "Sharp" and nd.mac == "00:1b:a9:11:22:33" and not nd.ports
        assert db.scalar(select(NetworkDevice).where(NetworkDevice.ip == "10.77.0.8")) is None
        assert db.scalar(select(NetworkDevice).where(NetworkDevice.ip == "10.77.0.9")) is None
        p = db.scalar(select(Printer).where(Printer.device_id == nd.id))
        assert p.status == "warning" and p.toner_low == "Cyan" and p.toner_min_pct == 6 and p.serial == "MX2651-12345", p.status_detail

    rows = {x["ip"]: x for x in c.get("/api/printers").json()["rows"]}
    x = rows["10.77.0.7"]
    assert x["status"] == "warning" and x["model"] == "SHARP MX-2651" and len(x["supplies"]) == 3 and x["alerts"], x
    # the demo printers (unless an earlier test cleared the network devices): port map connection, a silent one
    demo = {x["name"]: x for x in rows.values()}
    has_demo = "HR-LJ-M428" in demo
    if has_demo:
        assert demo["HR-LJ-M428"]["switch_port"] and demo["HR-LJ-M428"]["toner_out"] == "Black", demo["HR-LJ-M428"]
        assert demo["HQ-F1-LJ-E60165"]["poll_error"]

    al = {a["id"]: a for a in c.get("/api/alerts").json()}
    assert al["printer_toner_low"]["count"] >= 1 and not al["printer_toner_low"]["error"]
    if has_demo:
        for k in ("printer_error", "printer_toner_out", "printer_toner_low", "printer_service", "printer_no_response"):
            assert al[k]["count"] >= 1 and not al[k]["error"], (k, al[k])
        # printer MACs are not "unknown devices" on switch ports
        un = c.get("/api/alerts/unknown_mac").json()["rows"]
        assert not any(u["mac"] == demo["HR-LJ-M428"]["mac"] for u in un)
    counts = c.get("/api/summary").json()["counts"]
    assert counts["printers"] >= (7 if has_demo else 1) and counts["printers_attention"] >= 1, counts
    q = c.post("/api/query", json={"dataset": "v_network_devices"}).json()["rows"]
    assert any(r["kind"] == "printer" for r in q)

    # the scheduler polls printers no scan has reached for the interval
    with SessionLocal() as db:
        nd = db.scalar(select(NetworkDevice).where(NetworkDevice.ip == "10.77.0.7"))
        nd.last_polled = None
        db.commit()
        assert "10.77.0.7" in pr.due(db)
        assert "1 of 1 printers answered" == pr.poll(db, ["10.77.0.7"])
        assert "10.77.0.7" not in pr.due(db)
    assert 'id="prtable"' in c.get("/").text
print("printers OK")
