"""Devices list (v_all_devices): computers, Intune and Entra ID devices that match no computer, printers and network gear,
with a device type; the Entra ID device import (Graph /devices) and its links to computers.
Run: python tests/test_devices_list.py (DATABASE_URL set, demo loaded)."""
import io, json, logging, sys, urllib.error, urllib.parse
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from sqlalchemy import select
import netinv.main as m
from netinv import intune
from netinv.db import Device, EntraDevice, IntuneDevice, SessionLocal

TENANT, CLIENT, SECRET = "contoso.onmicrosoft.com", "11111111-2222-3333-4444-555555555555", "Xy7~Q8vS.secret-value_123"
STATE = {"devices": [], "entra": [], "entra_403": False}


class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass


def fake_open(req):
    url = req.full_url
    if url.startswith(intune.LOGIN):
        return Resp(json.dumps({"access_token": "tok-1", "expires_in": 3599}).encode())
    u = urllib.parse.urlparse(url)
    if u.path == "/v1.0/deviceManagement/managedDevices":
        return Resp(json.dumps({"value": STATE["devices"]}).encode())
    if u.path == "/v1.0/devices":
        if STATE["entra_403"]:
            raise urllib.error.HTTPError(url, 403, "x", {}, io.BytesIO(json.dumps({"error": {"message": "Insufficient privileges"}}).encode()))
        q = urllib.parse.parse_qs(u.query)
        assert "trustType" in q["$select"][0] or q["$select"] == ["id"], url
        half = len(STATE["entra"]) // 2
        if "skiptoken" in url:
            return Resp(json.dumps({"value": STATE["entra"][half:]}).encode())
        return Resp(json.dumps({"value": STATE["entra"][:half],
                                "@odata.nextLink": "https://graph.microsoft.com/v1.0/devices?$skiptoken=x&$select=id"}).encode())
    if u.path.endswith("/detectedApps"):
        return Resp(json.dumps({"value": []}).encode())
    raise AssertionError(f"unexpected Graph call {url}")


intune._open = fake_open


def mdev(iid, name, os, model, sync="2026-12-17T08:00:00Z", aad=None):
    return {"id": iid, "deviceName": name, "operatingSystem": os, "model": model, "lastSyncDateTime": sync,
            "serialNumber": "S-" + iid, "userPrincipalName": "alee@corp.example.com", "userDisplayName": "A Lee",
            "complianceState": "compliant", "azureADDeviceId": aad}


def edev(oid, name, os, trust, signin="2026-12-16T08:00:00Z", did=None, **kw):
    return {"id": oid, "deviceId": did or "d-" + oid, "displayName": name, "operatingSystem": os, "operatingSystemVersion": "1",
            "trustType": trust, "isManaged": False, "isCompliant": None, "accountEnabled": True,
            "approximateLastSignInDateTime": signin, "registrationDateTime": "2024-01-01T00:00:00Z", **kw}


def q(c, filters, fields=("hostname", "device_type", "source", "source_ref", "stale", "os", "last_user", "intune_user"), limit=500):
    r = c.post("/api/query", json={"dataset": "v_all_devices", "fields": list(fields), "filters": filters, "limit": limit, "count": True})
    assert r.status_code == 200, r.text
    return r.json()


with TestClient(m.app) as c:
    with SessionLocal() as db:
        pcs = sorted(db.scalars(select(Device)), key=lambda d: d.hostname)
        n_pcs, hyb, via = len(pcs), pcs[0].hostname, pcs[1].hostname
        user = db.execute(m.text("SELECT username, upn FROM ad_users WHERE upn IS NOT NULL LIMIT 1")).first()

    STATE["devices"] = [
        mdev("i-iphone", "Alee iPhone", "iOS", "iPhone 15"),
        mdev("i-ipad", "Ward iPad", "iPadOS", "iPad (10th generation)"),
        mdev("i-droid", "Galaxy", "Android", "SM-S918U"),
        mdev("i-tab", "Galaxy Tab", "Android", "Galaxy Tab S9"),
        mdev("i-mac", "MacBook-7", "macOS", "MacBookPro18,1"),
        mdev("i-old", "Old iPhone", "iOS", "iPhone 8", sync="2025-01-01T00:00:00Z"),       # stale
        mdev("i-pc", via, "Windows", "Latitude", aad="AAD-VIA"),                         # links to a computer by name
        mdev("i-unl", "Kiosk iPad", "iPadOS", "iPad", aad="AAD-KIOSK"),                  # unmatched, also in Entra
    ]
    if user and user[1]:
        STATE["devices"][0]["userPrincipalName"] = user[1].upper()
    STATE["entra"] = [
        edev("e-hyb", hyb.lower() + ".corp.example.com", "Windows", "ServerAd"),          # hybrid joined: same name as a PC
        edev("e-via", "SOMETHING", "Windows", "AzureAd", did="aad-via"),                  # the Intune record links it
        edev("e-kiosk", "Kiosk iPad", "IPad", "Workplace", did="AAD-KIOSK"),              # same object as an Intune row: not twice
        edev("e-phone", "Bob's Pixel", "Android", "Workplace"),                           # registered phone, not in Intune
        edev("e-ws", "HOME-PC", "Windows", "Workplace", signin=None),                     # never signed in: stale
        edev("e-srv", "AZ-SQL1", "Windows Server 2022", "AzureAd"),
        edev("e-prn", "Lobby printer", "Unknown", "AzureAd", profileType="Printer"),
    ]
    base = {"tenant": TENANT, "client_id": CLIENT, "secret": SECRET, "every_hours": 4}
    cfg = c.put("/api/intune/settings", json=base).json()
    assert cfg["entra"] and cfg["entra_permission"] == "Device.Read.All"            # on by default
    t = c.post("/api/intune/test").json()
    assert t["ok"] and "Entra ID devices can be read" in t["output"], t

    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "Entra ID: 7 devices, 2 linked to computers, 1 stale" in msg, msg
    with SessionLocal() as db:
        e = {r.object_id: r for r in db.scalars(select(EntraDevice))}
        assert db.get(Device, e["e-hyb"].device_id).hostname == hyb and e["e-hyb"].match_method == "name"
        assert db.get(Device, e["e-via"].device_id).hostname == via and e["e-via"].match_method == "intune"
        assert e["e-phone"].device_id is None and e["e-phone"].trust_type == "Workplace" and e["e-prn"].profile_type == "Printer"
        assert db.scalar(select(IntuneDevice).where(IntuneDevice.intune_id == "i-pc")).device_id is not None

    # the list: every computer once, the unmatched Intune devices, the Entra devices not already shown, network gear
    allrows = q(c, [], limit=5000)
    rows = allrows["rows"]
    src = lambda s: {r["source_ref"]: r for r in rows if r["source"] == s}   # noqa: E731
    assert len(src("computer")) == n_pcs
    it = src("intune")
    assert set(it) == {"i-iphone", "i-ipad", "i-droid", "i-tab", "i-mac", "i-old", "i-unl"}, set(it)
    assert {k: v["device_type"] for k, v in it.items()} == {"i-iphone": "phone", "i-ipad": "tablet", "i-droid": "phone",
                                                          "i-tab": "tablet", "i-mac": "computer", "i-old": "phone", "i-unl": "tablet"}
    assert it["i-old"]["stale"] == "Yes" and it["i-iphone"]["stale"] == "No"
    assert it["i-iphone"]["intune_user"] and (not user or not user[1] or it["i-iphone"]["last_user"] == user[0])
    en = src("entra")
    assert set(en) == {"e-phone", "e-ws", "e-srv", "e-prn"}, set(en)       # linked ones and the Intune twin are left out
    assert en["e-phone"]["device_type"] == "phone" and en["e-srv"]["device_type"] == "server" and en["e-prn"]["device_type"] == "printer"
    assert en["e-ws"]["device_type"] == "computer" and en["e-ws"]["stale"] == "Yes"
    nw = src("network")
    assert nw and {r["device_type"] for r in nw.values()} <= {"printer", "network"} and any(r["device_type"] == "printer" for r in nw.values())
    assert all(r["stale"] == "No" for r in src("computer").values())

    # filters the page uses: type, hide stale, presets limited to computers. MACs seen on the network (macdevices.py,
    # tested in test_mac_devices.py) are left out of these counts.
    from netinv.db import MacDevice
    with SessionLocal() as db:
        db.query(MacDevice).delete()
        db.commit()
    phones = q(c, [{"field": "device_type", "op": "eq", "value": "phone"}, {"field": "stale", "op": "eq", "value": "No"}])
    assert {r["source_ref"] for r in phones["rows"]} == {"i-iphone", "i-droid", "e-phone"}, phones
    assert q(c, [{"field": "source", "op": "eq", "value": "computer"}])["total"] == n_pcs
    types = {t["type"]: t["count"] for t in c.get("/api/device-types").json()}
    assert types["phone"] == 3 and types["tablet"] == 3 and types["computer"] >= n_pcs and "printer" in types, types
    assert {t["type"]: t["count"] for t in c.get("/api/device-types?stale=1").json()}["phone"] == 4

    # the list pages in two steps (keys first, then the page's columns): same rows, same order as the plain view
    from netinv import reports
    F = ["hostname", "device_type", "os", "last_user", "ip", "mac", "last_seen", "agent_status", "source", "source_ref", "stale"]
    with SessionLocal() as db:
        for spec in ({"sort": "hostname"}, {"sort": "last_user", "desc": True}, {"sort": "last_seen"}, {"sort": None},
                     {"sort": "hostname", "filters": [{"field": "device_type", "op": "eq", "value": "tablet"}]},
                     {"sort": "os", "filters": [{"field": "last_user", "op": "not_empty"}, {"field": "stale", "op": "eq", "value": "No"}]}):
            filters = spec.get("filters", [])
            got = []
            for off in range(0, 400, 7):          # odd page size: rows must not repeat or go missing across pages
                r = reports.run_query(db, "v_all_devices", F, filters=filters, sort=spec["sort"], desc=spec.get("desc", False),
                                      limit=7, offset=off, count=True)
                got += r["rows"]
                if len(r["rows"]) < 7:
                    break
            assert r["total"] == len(got) and len({(x["source"], x["source_ref"]) for x in got}) == len(got), spec
            where = reports.run_query(db, "v_all_devices", ["source_ref"], filters=filters, limit=100000)   # filters only
            assert {x["source_ref"] for x in got} == {x["source_ref"] for x in where["rows"]}, spec
            order = (f'ORDER BY "{spec["sort"]}" {"DESC" if spec.get("desc") else "ASC"} NULLS LAST, ' if spec["sort"] else "ORDER BY ") + "source, source_ref"
            plain = [dict(x._mapping) for x in db.execute(m.text(f'SELECT {", ".join(F)} FROM v_all_devices {order}'))]
            keep = {(x["source"], x["source_ref"]) for x in got}
            plain = [x for x in plain if (x["source"], x["source_ref"]) in keep]
            norm = lambda rows: [tuple(str(v)[:19] if v is not None else None for v in (x[c] for c in F)) for x in rows]   # noqa: E731
            assert norm(got) == norm(plain), (spec, norm(got)[:3], norm(plain)[:3])

    # pages for the non-computer rows
    d = c.get("/api/intune/device/i-unl").json()
    assert d["name"] == "Kiosk iPad" and d["apps"] == [] and [x["join"] for x in d["entra"]] == ["Registered"], d
    assert c.get("/api/intune/device/nope").status_code == 404
    d = c.get("/api/entra/device/e-phone").json()
    assert d["join"] == "Registered" and d["os"] == "Android" and d["last_sign_in"].startswith("2026-12-16")
    assert c.get("/api/entra/device/nope").status_code == 404
    # computer rows show the Entra join of the PC
    hy = q(c, [{"field": "hostname", "op": "eq", "value": hyb}], fields=("hostname", "entra_join", "entra_last_sign_in"))["rows"][0]
    assert hy["entra_join"] == "Hybrid joined" and hy["entra_last_sign_in"], hy

    # the column picker can save the new columns; the dataset is offered to reports
    assert c.put("/api/prefs/computers", json={"columns": ["hostname", "device_type", "source", "stale"], "v": 2}).status_code == 200
    assert any(x["name"] == "v_all_devices" for x in c.get("/api/datasets").json())

    # no Device.Read.All: the Intune import still works and says what's missing; Entra rows stay
    STATE["entra_403"] = True
    t = c.post("/api/intune/test").json()
    assert t["ok"] and "Device.Read.All" in t["output"], t
    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "8 Intune devices" in msg and "Entra ID devices not read" in msg and "Device.Read.All" in msg, msg
    assert c.get("/api/intune/settings").json()["last_ok"]
    STATE["entra_403"] = False

    # removed from Entra ID: gone; Entra off: not read at all
    STATE["entra"] = [x for x in STATE["entra"] if x["id"] != "e-phone"]
    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "1 no longer in Entra ID removed" in msg, msg
    assert "e-phone" not in {r["source_ref"] for r in q(c, [{"field": "source", "op": "eq", "value": "entra"}])["rows"]}
    c.put("/api/intune/settings", json={**base, "entra": False})
    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "Entra ID" not in msg, msg

print("devices list OK")
