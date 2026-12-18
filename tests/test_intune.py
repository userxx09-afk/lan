"""Microsoft Intune import with Graph faked at the HTTP layer: settings, sign-in, matching, apps, removal, views.
Run: python tests/test_intune.py (DATABASE_URL set, demo loaded)."""
import io, json, logging, sys, time, urllib.error, urllib.parse
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from sqlalchemy import select
import netinv.main as m
from netinv import intune
from netinv.db import ChangeEvent, Device, DeviceNic, IntuneDevice, SessionLocal, get_setting

TENANT, CLIENT = "contoso.onmicrosoft.com", "11111111-2222-3333-4444-555555555555"
SECRET = "Xy7~Q8vS.secret-value_123"
calls = []
STATE = {"devices": [], "apps": {}, "throttle": 0, "secret_ok": True}


class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass


def err(url, code, body):
    return urllib.error.HTTPError(url, code, "x", {"Retry-After": "0"}, io.BytesIO(json.dumps(body).encode()))


def fake_open(req):
    url = req.full_url
    calls.append((req.get_method(), url, req.headers.get("Authorization")))
    if url.startswith(intune.LOGIN):
        assert url == f"{intune.LOGIN}/{TENANT}/oauth2/v2.0/token", url
        form = urllib.parse.parse_qs(req.data.decode())
        assert form["client_id"] == [CLIENT] and form["grant_type"] == ["client_credentials"]
        assert form["scope"] == ["https://graph.microsoft.com/.default"]
        if form["client_secret"] != [SECRET] or not STATE["secret_ok"]:
            raise err(url, 401, {"error": "invalid_client", "error_codes": [7000215],
                                 "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"})
        return Resp(json.dumps({"access_token": "tok-1", "expires_in": 3599}).encode())
    assert req.headers.get("Authorization") == "Bearer tok-1"
    if STATE["throttle"]:
        STATE["throttle"] -= 1
        raise err(url, 429, {"error": {"message": "Too many requests"}})
    path = urllib.parse.urlparse(url).path
    if "skiptoken=2" in url:
        return Resp(json.dumps({"value": STATE["devices"][len(STATE["devices"]) // 2:]}).encode())
    if path == "/v1.0/deviceManagement/managedDevices":
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        if q.get("$top") == ["1"]:
            return Resp(json.dumps({"value": STATE["devices"][:1]}).encode())
        assert "serialNumber" in q["$select"][0] and "skiptoken" not in url
        half = len(STATE["devices"]) // 2       # two pages, to follow @odata.nextLink
        return Resp(json.dumps({"value": STATE["devices"][:half],
                                "@odata.nextLink": "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=2"}).encode())
    if path == "/v1.0/devices":         # Entra ID devices (none in this test: see test_devices_list.py)
        return Resp(json.dumps({"value": []}).encode())
    if path.endswith("/detectedApps"):
        iid = path.split("/")[-2]
        return Resp(json.dumps({"value": STATE["apps"].get(iid, [])}).encode())
    raise AssertionError(f"unexpected Graph call {url}")


intune._open = fake_open
intune.time.sleep = lambda s: None


def mdev(iid, name, serial=None, os="Windows", sync="2026-12-17T08:00:00Z", **kw):
    return {"id": iid, "deviceName": name, "serialNumber": serial, "operatingSystem": os, "osVersion": "10.0.22631.4602",
            "complianceState": kw.pop("compliance", "compliant"), "managedDeviceOwnerType": kw.pop("owner", "company"),
            "lastSyncDateTime": sync, "enrolledDateTime": "2025-01-02T03:04:05Z", "userPrincipalName": "alee@corp.example.com",
            "userDisplayName": "A Lee", "manufacturer": "Dell Inc.", "model": "Latitude 7440", "isEncrypted": True,
            "physicalMemoryInBytes": 17179869184, "totalStorageSpaceInBytes": 511101108224, "freeStorageSpaceInBytes": 0,
            "azureADDeviceId": "00000000-0000-0000-0000-000000000000", **kw}


# pure helpers
assert intune.norm_serial("To be filled by O.E.M.") is None and intune.norm_serial("0000000") is None
assert intune.norm_serial(" 5cg1234xyz ") == "5CG1234XYZ" and intune.norm_serial("abc") is None
assert intune.clean_tenant(" Contoso.OnMicrosoft.com ") == "contoso.onmicrosoft.com"
for bad in ("http://x", "a b", "contoso"):
    try:
        intune.clean_tenant(bad)
        raise SystemExit(f"tenant accepted {bad!r}")
    except ValueError:
        pass
try:   # a nextLink pointing elsewhere is never followed (the bearer token would go with it)
    with SessionLocal() as db:
        intune._graph(db, "https://evil.example.com/v1.0/x")
    raise SystemExit("followed a non-Graph link")
except intune.IntuneError:
    pass

with TestClient(m.app) as c:
    with SessionLocal() as db:
        pcs = list(db.scalars(select(Device).where(Device.serial.is_not(None)).order_by(Device.hostname).limit(3)))
        by_serial, by_name, by_mac = pcs[0], pcs[1], pcs[2]
        mac = db.scalar(select(DeviceNic.mac).where(DeviceNic.device_id == by_mac.id))
        assert mac, "demo PC without a NIC"
        info = {"serial": (by_serial.hostname, by_serial.serial), "serial_model": by_serial.model, "name": by_name.hostname, "mac": (by_mac.hostname, mac)}
        blank = db.scalar(select(Device).where(Device.hostname.not_in([p.hostname for p in pcs])).order_by(Device.hostname))
        blank.serial = blank.model = blank.manufacturer = None
        blank.ram_gb = None
        db.commit()
        info["blank"] = blank.hostname

    # not set up: settings say so, import refused, nothing sent
    cfg = c.get("/api/intune/settings").json()
    assert not cfg["configured"] and not cfg["enabled"] and cfg["permission"] == "DeviceManagementManagedDevices.Read.All"
    assert c.post("/api/intune/import").status_code == 400 and not calls
    t = c.post("/api/intune/test").json()
    assert not t["ok"] and "isn't set up" in t["output"] and not calls

    # validation
    base = {"tenant": TENANT, "client_id": CLIENT, "every_hours": 6}
    assert c.put("/api/intune/settings", json={**base, "tenant": "not a tenant"}).status_code == 400
    assert c.put("/api/intune/settings", json={**base, "client_id": "abc"}).status_code == 400
    r = c.put("/api/intune/settings", json={**base, "secret": "99999999-8888-7777-6666-555555555555"})
    assert r.status_code == 400 and "Secret ID" in r.text

    # save: the secret is encrypted and never returned
    r = c.put("/api/intune/settings", json={**base, "secret": SECRET})
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["configured"] and cfg["secret_set"] and cfg["every_hours"] == 6 and not cfg["enabled"] and not cfg["create"]
    assert SECRET not in r.text and SECRET not in c.get("/api/intune/settings").text
    with SessionLocal() as db:
        enc = get_setting(db, "intune:secret")
        assert enc and SECRET not in enc
        assert not intune.due(db)            # saved but not enabled: the scheduler leaves it alone
    c.put("/api/intune/settings", json={**base, "secret": ""})      # blank keeps the saved secret
    assert c.get("/api/intune/settings").json()["secret_set"]

    # wrong secret: a clear message
    STATE["secret_ok"] = False
    t = c.post("/api/intune/test").json()
    assert not t["ok"] and "client secret is wrong" in t["output"], t
    STATE["secret_ok"] = True

    # devices: one per match rule, one unmatched Windows PC, one phone, a duplicate enrolment, a blank-field PC
    STATE["devices"] = [
        mdev("i-serial", "RENAMED-PC", serial=info["serial"][1].lower(), compliance="noncompliant"),
        mdev("i-name", info["name"].lower() + ".corp.example.com", serial="Default string"),
        mdev("i-mac", "SOMETHING-ELSE", serial="ZZ-NOT-HERE", ethernetMacAddress=info["mac"][1].replace(":", "").upper()),
        mdev("i-new", "NEWPC-001", serial="NEWSERIAL01"),
        mdev("i-phone", "Alee iPhone", serial="F2LXK0ABCDEF", os="iOS", owner="personal"),
        mdev("i-name-old", info["name"], sync="2025-06-01T00:00:00Z"),           # older enrolment of the same PC
        mdev("i-blank", info["blank"], serial="BLANKFILL99"),
    ]
    STATE["apps"] = {"i-serial": [{"displayName": "Google Chrome", "version": "131.0", "publisher": "Google LLC", "sizeInByte": 1048576 * 300},
                                  {"displayName": "Google Chrome", "version": "131.0"}, {"displayName": "Zoom", "version": "6.2"}]}
    STATE["throttle"] = 1           # first Graph call is throttled once and retried
    calls.clear()
    t = c.post("/api/intune/test").json()
    assert t["ok"] and "Signed in" in t["output"], t

    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "7 Intune devices" in msg and "1 by serial number" in msg and "2 by name" in msg and "1 by MAC address" in msg, msg
    assert "apps read for 7" in msg, msg
    assert not any(SECRET in (a or "") for _, u, a in calls) and all(u.startswith(("https://login.microsoftonline.com/", "https://graph.microsoft.com/")) for _, u, _a in calls)

    with SessionLocal() as db:
        rows = {r.intune_id: r for r in db.scalars(select(IntuneDevice))}
        host = lambda iid: rows[iid].device_id and db.get(Device, rows[iid].device_id).hostname  # noqa: E731
        assert host("i-serial") == info["serial"][0] and rows["i-serial"].match_method == "serial"
        assert host("i-name") == info["name"] and rows["i-name"].match_method == "name"
        assert host("i-mac") == info["mac"][0] and rows["i-mac"].match_method == "mac"
        assert rows["i-new"].device_id is None and rows["i-phone"].device_id is None
        assert rows["i-name-old"].device_id is None          # the PC keeps the enrolment that synced last
        assert rows["i-serial"].ram_gb == 16.0 and rows["i-serial"].storage_free_gb is None and rows["i-serial"].azure_ad_device_id is None
        assert sorted((a.name, a.version) for a in rows["i-serial"].apps) == [("Google Chrome", "131.0"), ("Zoom", "6.2")]
        assert rows["i-serial"].apps_for_sync == rows["i-serial"].last_sync
        assert not db.scalar(select(Device).where(Device.hostname == "NEWPC-001"))   # create is off
        b = db.scalar(select(Device).where(Device.hostname == info["blank"]))
        assert b.serial == "BLANKFILL99" and b.model == "Latitude 7440" and b.manufacturer == "Dell Inc." and b.ram_gb == 16.0
        s = db.scalar(select(Device).where(Device.hostname == info["serial"][0]))
        assert s.model == info["serial_model"]       # scan data is never overwritten
        assert db.scalar(select(ChangeEvent).where(ChangeEvent.device_id == b.id, ChangeEvent.kind == "intune"))

    # pages: computer page, Computers columns, reports, alert, unmatched list
    d = c.get(f"/api/devices/{info['serial'][0]}").json()
    assert d["intune"]["compliance"] == "noncompliant" and len(d["intune"]["apps"]) == 2 and d["intune"]["match_method"] == "serial"
    assert c.get(f"/api/devices/{info['name']}").json()["intune"]["intune_id"] == "i-name"
    q = c.post("/api/query", json={"dataset": "v_devices", "fields": ["hostname", "intune_compliance", "intune_user"],
                                   "filters": [{"field": "hostname", "op": "eq", "value": info["serial"][0]}]}).json()["rows"][0]
    assert q["intune_compliance"] == "noncompliant" and q["intune_user"] == "alee@corp.example.com", q
    apps = c.post("/api/query", json={"dataset": "v_intune_apps", "filters": [{"field": "hostname", "op": "eq", "value": info["serial"][0]}]}).json()
    assert len(apps["rows"]) == 2, apps
    al = {a["id"]: a for a in c.get("/api/alerts").json()}
    assert al["intune_noncompliant"]["count"] >= 1 and not al["intune_noncompliant"]["error"]
    un = c.get("/api/intune/devices?linked=0").json()
    assert {u["intune_id"] for u in un} == {"i-new", "i-phone", "i-name-old"}, un
    cfg = c.get("/api/intune/settings").json()
    assert cfg["devices"] == 7 and cfg["linked"] == 4 and cfg["last_ok"] and "7 Intune devices" in cfg["last_result"]

    # second run: apps only re-read for devices that synced since; create on adds the company Windows PC only;
    # a device gone from Intune is removed
    c.put("/api/intune/settings", json={**base, "create": True, "enabled": True})
    STATE["devices"] = [d_ for d_ in STATE["devices"] if d_["id"] != "i-mac"]
    STATE["devices"][0]["lastSyncDateTime"] = "2026-12-17T12:00:00Z"
    STATE["apps"]["i-serial"] = [{"displayName": "Zoom", "version": "6.3"}]
    calls.clear()
    with SessionLocal() as db:
        msg = intune.import_devices(db, "test")
    assert "1 no longer in Intune removed" in msg and "1 added to the computers" in msg and "apps read for 1 device" in msg, msg
    assert sum("/detectedApps" in u for _, u, _a in calls) == 1
    with SessionLocal() as db:
        new = db.scalar(select(Device).where(Device.hostname == "NEWPC-001"))
        assert new and new.serial == "NEWSERIAL01"
        assert db.scalar(select(IntuneDevice).where(IntuneDevice.intune_id == "i-new")).device_id == new.id
        assert not db.scalar(select(Device).where(Device.hostname == "ALEE IPHONE"))
        assert not db.scalar(select(IntuneDevice).where(IntuneDevice.intune_id == "i-mac"))
        assert [a.version for a in db.scalar(select(IntuneDevice).where(IntuneDevice.intune_id == "i-serial")).apps] == ["6.3"]
        assert not intune.due(db)        # just ran

    # a Graph permission error is reported clearly and recorded as a failed run
    real = intune._open
    intune._open = lambda req: (_ for _ in ()).throw(err(req.full_url, 403, {"error": {"message": "Forbidden"}})) \
        if "graph.microsoft.com" in req.full_url else real(req)
    with SessionLocal() as db:
        try:
            intune.import_devices(db, "test")
            raise SystemExit("import passed on 403")
        except intune.IntuneError as e:
            assert "DeviceManagementManagedDevices.Read.All" in str(e) and "admin consent" in str(e)
    intune._open = real
    cfg = c.get("/api/intune/settings").json()
    assert not cfg["last_ok"] and "admin consent" in cfg["last_result"] and cfg["devices"] == 6   # failed run keeps the data

    # background "Import now" from the API
    assert c.post("/api/intune/import").json()["started"]
    for _ in range(100):
        if not c.get("/api/intune/settings").json()["running"]:
            break
        time.sleep(0.05)
    assert c.get("/api/intune/settings").json()["last_ok"]

    # remove secret
    cfg = c.put("/api/intune/settings", json={**base, "clear_secret": True}).json()
    assert not cfg["secret_set"] and not cfg["configured"]

print("intune OK")
