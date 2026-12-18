"""MAC makers from the IEEE registry (MA-L / MA-M / MA-S, downloaded or netaddr's copy), likely device types, the
mac_devices table, automatic checks of likely printers and the API (0.52).
Run: python tests/test_mac_devices.py (DATABASE_URL set, demo loaded)."""
import logging, os, sys, tempfile, time
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
tmp = tempfile.mkdtemp()
os.environ["NETINV_CONFIG"] = str(Path(tmp) / "config.toml")      # the server's data folder (ieee-oui/ goes here)

from fastapi.testclient import TestClient
from sqlalchemy import select
import netinv.main as m
from netinv import devtype, macdevices, macvendor, printerid, printers
from netinv.config import settings
from netinv.db import ArpEntry, IpSighting, MacDevice, NetworkDevice, SessionLocal, init_db, utcnow
init_db(settings.database_url)

# ------------------------------------------------------------------ IEEE registry
macvendor.load(force=True)
assert "netaddr" in macvendor.status()["source"], macvendor.status()
assert macvendor.lookup("00:21:b7:01:02:03").startswith("LEXMARK")
assert macvendor.lookup("00-1B-A9") == "Brother industries, LTD."               # a prefix alone works
assert macvendor.lookup("da:a1:19:00:00:01") is None and macvendor.is_random("da:a1:19:00:00:01")
assert macvendor.lookup("8c:1f:64:a1:23:45") is None                            # MA-M block: not in netaddr

HDR = "Registry,Assignment,Organization Name,Organization Address\n"
MAL = HDR + "".join(f"MA-L,{i:06X},Filler {i},Somewhere\n" for i in range(1200)) + \
    'MA-L,0021B7,"LEXMARK INTERNATIONAL, INC.",Lexington KY US\nMA-L,8C1F64,IEEE Registration Authority,Piscataway\n' \
    "MA-L,644ED7,HP Inc.,Spring TX US\n"
MAM = HDR + "".join(f"MA-M,{i:07X},Small {i},X\n" for i in range(20)) + "MA-M,8C1F64A,Acme Infusion Pumps,X\n"
OUI36 = HDR + "".join(f"MA-S,{i:09X},Tiny {i},X\n" for i in range(20)) + "MA-S,8C1F64A12,Polycom Sub-block,X\n"
calls = []


def fake_fetch(url):
    calls.append(url)
    if url.endswith("iab.csv"):
        raise OSError("HTTP Error 418: I'm a teapot")
    return {"oui.csv": MAL, "mam.csv": MAM, "oui36.csv": OUI36}[url.rsplit("/", 1)[1]]


r = macvendor.update(fetch=fake_fetch)
assert r["ok"] and "iab.csv" in r["message"] and "418" in r["message"], r
assert len(calls) == 4 and all(u.startswith("https://standards-oui.ieee.org/") for u in calls), calls
st = macvendor.status()
assert st["source"].startswith("IEEE registry, downloaded") and st["counts"]["mam.csv"] == 21 and st["dated"], st
assert (Path(tmp) / "ieee-oui" / "oui.csv").exists()
# longest prefix first: MA-S beats MA-M beats MA-L; the IEEE's own name for shared blocks is never the answer
assert macvendor.lookup("8c:1f:64:a1:2f:ff") == "Polycom Sub-block"
assert macvendor.lookup("8c:1f:64:a3:00:00") == "Acme Infusion Pumps"
assert macvendor.lookup("8c:1f:64:b0:00:00") is None
assert macvendor.lookup("00:21:b7:00:00:09") == "LEXMARK INTERNATIONAL, INC."
assert macvendor.lookup("3c:2a:f4:00:00:01") == "Brother Industries, LTD."          # not in our list: netaddr fallback
assert printerid.oui_vendor("00:21:b7:00:00:09") == "LEXMARK INTERNATIONAL, INC."    # printer identification uses it too
# a bad download keeps the old copy
bad = macvendor.update(fetch=lambda u: "<html>blocked</html>")
assert not bad["ok"] and macvendor.lookup("8c:1f:64:a3:00:00") == "Acme Infusion Pumps", bad
assert not macvendor.due()

# ------------------------------------------------------------------ device types
def ty(mac, host=None, **h):
    c = devtype.classify(mac, hostname=host, hints=h)
    return c["type"], c["pct"], c["maker"]

assert ty("00:21:b7:00:00:01")[0::2] == ("printer", "Lexmark") and ty("00:21:b7:00:00:01")[1] >= 90
assert ty("3c:2a:f4:00:00:01", "BRN3C2AF4000001")[:2] == ("printer", 99)
t, p, mk = ty("64:4e:d7:00:00:01", wired=True)                  # an HP MAC that isn't a PC: maybe a printer
assert (t, mk) == ("printer", "HP") and 25 <= p < 50, (t, p)
assert ty("64:4e:d7:00:00:01", "NPI3C2AF4")[:2] == ("printer", 94)
assert ty("64:4e:d7:00:00:01", is_computer=True)[:2] == ("computer", 98)          # one of ours: certain
assert ty("64:4e:d7:00:00:01", is_computer=True, os="Windows Server 2022")[0] == "server"
assert ty("64:4e:d7:00:00:01", "DESKTOP-AB12CD3", wired=True)[0] == "computer"
assert ty("64:4e:d7:00:00:01", wired=True, not_printer=True)[0] != "printer"      # checked: no printer there
assert ty("f4:5c:89:00:00:01", "Dana-iPhone")[:3] == ("phone", 97, "Apple")
assert ty("f4:5c:89:00:00:01", "Danas-iPad")[0] == "tablet"
assert ty("f4:5c:89:00:00:01", wired=True)[0] == "computer"
assert ty("00:04:f2:00:00:01")[0] == "voip_phone" and ty("00:0b:82:00:00:01", lldp_kind="phone")[1] >= 95
assert ty("00:15:5d:00:00:01")[0] == "vm" and ty("02:42:ac:11:00:02")[0] == "vm"
assert ty("da:a1:19:00:00:01")[0] == "phone"                                     # private Wi-Fi address
assert ty("00:21:b7:00:00:01", printer=True)[:2] == ("printer", 99)
assert ty("8c:1f:64:a3:00:00")[0] == "unknown"                                   # maker known, kind not
assert devtype.classify("aa", hints={"intune_type": "iPad"})["type"] == "tablet"
assert devtype.BROAD["voip_phone"] == "phone" and devtype.BROAD["camera"] == "other"
assert set(devtype.BROAD.values()) <= {"computer", "server", "phone", "tablet", "printer", "network", "other"}
assert devtype.maker_of("Shenzhen Foo Technology Co.,Ltd")[0] == "Shenzhen Foo Technology"
assert devtype.maker_of("Aruba, a Hewlett Packard Enterprise Company")[1] == "network"
assert devtype.maker_of("Hewlett Packard Enterprise")[0] == "HPE" and devtype.maker_of("Hewlett Packard")[0] == "HP"

# ------------------------------------------------------------------ the table, likely printers, the API
with SessionLocal() as db:
    for ip in ("10.77.0.5", "10.77.0.6", "10.77.1.7", "10.77.0.8"):
        db.query(ArpEntry).filter(ArpEntry.ip == ip).delete()
    db.query(IpSighting).filter(IpSighting.ip.like("10.77.0.%")).delete()
    db.query(MacDevice).filter(MacDevice.mac.like("%:77:00:0_")).delete()
    now = utcnow()
    db.add_all([ArpEntry(ip="10.77.0.5", mac="00:21:b7:77:00:05", source="test", last_seen=now),     # Lexmark
                ArpEntry(ip="10.77.0.6", mac="64:4e:d7:77:00:06", source="test", last_seen=now),     # HP, not a PC
                ArpEntry(ip="10.77.1.7", mac="00:04:f2:77:00:07", source="test", last_seen=now),     # Polycom
                ArpEntry(ip="10.77.0.8", mac="64:4e:d7:77:00:08", source="test", last_seen=now),     # HP, named NPI...
                IpSighting(ip="10.77.0.8", mac="64:4e:d7:77:00:08", hostname="NPI770008", source="dhcp:test", last_seen=now)])
    db.commit()
    n = macdevices.refresh(db)
    assert n >= 4
    got = {r.mac: r for r in db.scalars(select(MacDevice).where(MacDevice.mac.like("%:77:00:0_")))}
    assert got["00:21:b7:77:00:05"].device_type == "printer" and got["00:21:b7:77:00:05"].maker == "Lexmark"
    assert got["00:21:b7:77:00:05"].ip == "10.77.0.5" and got["00:21:b7:77:00:05"].sources == "arp"
    assert got["00:04:f2:77:00:07"].device_type == "voip_phone"
    assert got["64:4e:d7:77:00:08"].hostname == "NPI770008" and got["64:4e:d7:77:00:08"].type_pct >= 90
    assert "dhcp" in got["64:4e:d7:77:00:08"].sources
    picks = dict(macdevices.hunt_ips(db))
    assert {"10.77.0.5", "10.77.0.6", "10.77.0.8"} <= set(picks) and "10.77.1.7" not in picks, picks
    order = [ip for ip, _ in macdevices.hunt_ips(db)]
    assert order.index("10.77.0.8") < order.index("10.77.0.6")                   # surest first
    cands = {c["mac"]: c for c in printers.candidates(db, limit=5000)}
    assert "64:4e:d7:77:00:06" in cands and "HP" in (cands["64:4e:d7:77:00:06"]["vendor"] or ""), cands.get("64:4e:d7:77:00:06")
    assert "00:04:f2:77:00:07" not in cands

# the hunt: starts a Find printers scan of the likely printers and records what answered
import netinv.devscan as devscan
started = []


def fake_start(db, who, ips, add=False):
    started.append((who, list(ips), add))
    devscan.DONE["once:test"] = {"ok": True, "message": "", "ips": ips, "finished": time.time(), "results": {
        "10.77.0.5": {"ok": True, "message": "printer, ready"},
        "10.77.0.6": {"ok": False, "message": "not a printer (30% sure it is; printers are kept from 50%)"}}}
    return {"ok": True, "key": "once:test", "ips": ips, "output": "Scanning"}


real_start = devscan.start
devscan.start = fake_start
try:
    with SessionLocal() as db:
        res = macdevices.hunt(db)
    assert res["started"] and started and started[0][2] is True and "10.77.0.6" in started[0][1], started
    for _ in range(100):
        with SessionLocal() as db:
            r6 = db.get(MacDevice, "64:4e:d7:77:00:06")
            if r6.probe_result and r6.probe_result != "checking...":
                break
        time.sleep(0.05)
    with SessionLocal() as db:
        r5, r6, r8 = (db.get(MacDevice, f"{p}:77:00:0{i}") for p, i in (("00:21:b7", 5), ("64:4e:d7", 6), ("64:4e:d7", 8)))
        assert r5.probe_result == "printer found", r5.probe_result
        assert r6.probe_result.startswith("no printer answered: not a printer"), r6.probe_result
        assert r6.device_type != "printer", (r6.device_type, r6.why)                    # an HP that isn't a printer
        assert r8.probed and "10.77.0.6" not in dict(macdevices.hunt_ips(db))            # not again for a week
finally:
    devscan.start = real_start

with TestClient(m.app) as c:
    d = c.get("/api/macdevices").json()
    assert d["rows"] and d["types"]["voip_phone"] and d["vendor_list"]["source"] and d["auto_printers"] is True, d.keys()
    row = next(r for r in d["rows"] if r["mac"] == "00:04:f2:77:00:07")
    assert row["type"] == "voip_phone" and row["broad"] == "phone" and row["type_label"] == "Desk / VoIP phone", row
    assert all(not r["computer"] for r in d["rows"])
    allr = c.get("/api/macdevices?computers=true").json()["rows"]
    assert len(allr) >= len(d["rows"]) and any(r["computer"] for r in allr)
    lk = c.get("/api/macdevices/lookup?mac=00-21-B7").json()
    assert lk["oui_org"].startswith("LEXMARK") and lk["type"] == "printer" and lk["prefix"] == "0021B7", lk
    assert c.get("/api/macdevices/lookup?mac=00").status_code == 400
    assert c.post("/api/macdevices/refresh").json()["ok"]
    assert c.post("/api/macdevices/settings", json={"auto_printers": False, "auto_vendor": True}).json()["ok"]
    assert c.get("/api/macdevices").json()["auto_printers"] is False
    c.post("/api/macdevices/settings", json={"auto_printers": True, "auto_vendor": True})
    find = c.get("/api/printers/find?q=64:4e:d7:77:00:08").json()
    assert any(o["mac"] == "64:4e:d7:77:00:08" for o in find["others"]), find
# the Devices list (v_all_devices) shows these as source "mac", without the computers' or printers' MACs
from sqlalchemy import text
with SessionLocal() as db:
    rows = {r["mac"]: r for r in db.execute(text("SELECT mac, device_type, source, manufacturer, hostname FROM v_all_devices "
                                                  "WHERE source = 'mac'")).mappings()}
    assert rows["00:04:f2:77:00:07"]["device_type"] == "voip_phone" and rows["00:04:f2:77:00:07"]["manufacturer"] == "Polycom", rows
    assert rows["64:4e:d7:77:00:08"]["hostname"] == "NPI770008"
    comp_macs = {m for (m,) in db.execute(text("SELECT mac FROM mac_devices WHERE matched_computer = 1"))}
    nd_macs = {m for (m,) in db.execute(text("SELECT mac FROM network_devices WHERE mac IS NOT NULL"))}
    assert not (set(rows) & (comp_macs | nd_macs))
print("mac devices OK")
