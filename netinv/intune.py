"""Microsoft Intune: import managed devices (and the apps Intune detected on them) from Microsoft Graph.

Read only. NetInventory signs in as an Entra ID app registration with a client secret (client credentials flow) and
only reads: the one Graph permission it needs is DeviceManagementManagedDevices.Read.All (application). The secret
is encrypted on this server like the scan credentials and never sent to the browser.

Each import lists every managed device (compliance, OS, serial, model, primary user, enrolment, storage, MACs),
stores it in intune_devices and links it to a computer:
  1. the computer it was linked to before, while that still exists;
  2. the same serial number (when exactly one computer has it, and it isn't a placeholder like "Default string");
  3. the same computer name;
  4. one of its Wi-Fi / Ethernet MAC addresses on a computer's network adapter.
Blank serial / make / model / RAM on a linked computer are filled in from Intune; nothing the scan or agent found is
overwritten. Unmatched Windows devices can optionally be added to Computers. Devices that are no longer in Intune are
removed from intune_devices at the next full import.

Detected apps are read per device (managedDevices/{id}/detectedApps), only for devices that synced with Intune since
their apps were last read, and at most APPS_PER_RUN devices per import, so a big first import catches up over a few
runs instead of hammering Graph.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from sqlalchemy import select

from .db import CollectorRun, Device, DeviceNic, EntraDevice, IntuneApp, IntuneDevice, get_setting, norm_host, norm_mac, set_setting, utcnow
from .secrets import decrypt, encrypt

log = logging.getLogger(__name__)

LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com"
PERMISSION = "DeviceManagementManagedDevices.Read.All"
ENTRA_PERMISSION = "Device.Read.All"
ENTRA_SELECT = ("id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,accountEnabled,"
                "manufacturer,model,profileType,approximateLastSignInDateTime,registrationDateTime")
STALE_DAYS = 90                   # an Entra device that hasn't signed in for this long counts as stale
TIMEOUT = 60
APPS_PER_RUN = 2000
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")      # a NetBIOS-safe computer name
SELECT = ("id,deviceName,azureADDeviceId,serialNumber,manufacturer,model,operatingSystem,osVersion,complianceState,"
          "managementState,managementAgent,managedDeviceOwnerType,enrolledDateTime,lastSyncDateTime,userPrincipalName,"
          "userDisplayName,emailAddress,isEncrypted,jailBroken,totalStorageSpaceInBytes,freeStorageSpaceInBytes,"
          "physicalMemoryInBytes,wiFiMacAddress,ethernetMacAddress,imei,phoneNumber,deviceCategoryDisplayName,"
          "enrollmentProfileName")
# Serial numbers that many machines share, so they can't identify one.
JUNK_SERIALS = {"", "0", "00000000", "none", "null", "n/a", "na", "default string", "to be filled by o.e.m.",
                "to be filled by oem", "system serial number", "chassis serial number", "not specified", "not applicable",
                "123456789", "0123456789", "1234567890", "serial", "invalid", "unknown", "oem", "xxxxxxxx"}

_token: dict = {}                 # cached access token: {"key": (tenant, client), "value": str, "expires": epoch}
_busy = threading.Lock()          # one import at a time (scheduler and "Import now")


class IntuneError(Exception):
    pass


# ------------------------------------------------------------------ settings
def config(db) -> dict:
    """What the Settings page shows. The client secret never leaves the server."""
    from sqlalchemy import func
    total = db.scalar(select(func.count()).select_from(IntuneDevice)) or 0
    linked = db.scalar(select(func.count()).select_from(IntuneDevice).where(IntuneDevice.device_id.is_not(None))) or 0
    return {"enabled": get_setting(db, "intune:enabled", "0") == "1",
            "tenant": get_setting(db, "intune:tenant"), "client_id": get_setting(db, "intune:client_id"),
            "secret_set": bool(get_setting(db, "intune:secret")),
            "every_hours": _every(db), "apps": get_setting(db, "intune:apps", "1") == "1",
            "fill": get_setting(db, "intune:fill", "1") == "1", "create": get_setting(db, "intune:create", "0") == "1",
            "configured": configured(db), "running": _busy.locked(),
            "last_run": get_setting(db, "intune:last_run"), "last_ok": get_setting(db, "intune:last_ok") == "1",
            "last_result": get_setting(db, "intune:last_result"),
            "devices": total, "linked": linked, "unlinked": total - linked, "permission": PERMISSION,
            "entra": get_setting(db, "intune:entra", "1") == "1", "entra_permission": ENTRA_PERMISSION,
            "entra_devices": db.scalar(select(func.count()).select_from(EntraDevice)) or 0,
            "entra_linked": db.scalar(select(func.count()).select_from(EntraDevice).where(EntraDevice.device_id.is_not(None))) or 0}


def _every(db) -> int:
    try:
        return max(1, min(168, int(get_setting(db, "intune:every_hours", "4") or 4)))
    except ValueError:
        return 4


def configured(db) -> bool:
    return bool(get_setting(db, "intune:tenant") and get_setting(db, "intune:client_id") and get_setting(db, "intune:secret"))


def clean_tenant(v: str | None) -> str | None:
    v = (v or "").strip().lower()
    if not v:
        return None
    if GUID_RE.match(v) or DOMAIN_RE.match(v):
        return v
    raise ValueError("The tenant must be the Directory (tenant) ID, a GUID, or a domain like contoso.onmicrosoft.com")


def save(db, body: dict) -> None:
    tenant = clean_tenant(body.get("tenant"))
    client = (body.get("client_id") or "").strip().lower() or None
    if client and not GUID_RE.match(client):
        raise ValueError("The Application (client) ID must be a GUID, like 11111111-2222-3333-4444-555555555555")
    try:
        every = max(1, min(168, int(body.get("every_hours") or 4)))
    except (TypeError, ValueError):
        raise ValueError("Import interval must be a number of hours") from None
    secret = (body.get("secret") or "").strip()
    if secret and (len(secret) > 512 or any(c.isspace() for c in secret)):
        raise ValueError("That doesn't look like a client secret value (copy the Value column, not the Secret ID)")
    if secret and GUID_RE.match(secret):
        raise ValueError("That looks like the Secret ID. Paste the secret's Value instead (shown once when it's created).")
    if (tenant, client) != (get_setting(db, "intune:tenant"), get_setting(db, "intune:client_id")):
        _token.clear()
    set_setting(db, "intune:enabled", "1" if body.get("enabled") else "0")
    set_setting(db, "intune:tenant", tenant)
    set_setting(db, "intune:client_id", client)
    set_setting(db, "intune:every_hours", str(every))
    set_setting(db, "intune:apps", "1" if body.get("apps", True) else "0")
    set_setting(db, "intune:fill", "1" if body.get("fill", True) else "0")
    set_setting(db, "intune:create", "1" if body.get("create") else "0")
    set_setting(db, "intune:entra", "1" if body.get("entra", True) else "0")
    if body.get("clear_secret"):
        set_setting(db, "intune:secret", None)
        _token.clear()
    elif secret:
        set_setting(db, "intune:secret", encrypt(secret))
        _token.clear()


def due(db, now=None) -> bool:
    if get_setting(db, "intune:enabled", "0") != "1" or not configured(db) or _busy.locked():
        return False
    last = get_setting(db, "intune:last_run")
    if not last:
        return True
    try:
        age = ((now or utcnow()) - datetime.fromisoformat(last)).total_seconds()
    except ValueError:
        return True
    return age >= _every(db) * 3600


# ------------------------------------------------------------------ HTTP
def _open(req):
    return urllib.request.urlopen(req, timeout=TIMEOUT)


def _token_for(db) -> str:
    tenant, client, sec = get_setting(db, "intune:tenant"), get_setting(db, "intune:client_id"), get_setting(db, "intune:secret")
    if not (tenant and client and sec):
        raise IntuneError("Intune isn't set up yet. Add the tenant ID, application (client) ID and client secret in Settings > Microsoft Intune.")
    key = (tenant, client)
    if _token.get("key") == key and _token.get("expires", 0) > time.time() + 120:
        return _token["value"]
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": decrypt(sec),
                                   "scope": f"{GRAPH}/.default"}).encode()
    req = urllib.request.Request(f"{LOGIN}/{urllib.parse.quote(tenant)}/oauth2/v2.0/token", data=data, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
    try:
        with _open(req) as r:
            d = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise IntuneError(_sign_in_error(e)) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise IntuneError(f"Can't reach {LOGIN}: {getattr(e, 'reason', e)}. The server needs outbound HTTPS to "
                          "login.microsoftonline.com and graph.microsoft.com.") from None
    if not d.get("access_token"):
        raise IntuneError("Microsoft sign-in answered without an access token.")
    _token.update(key=key, value=d["access_token"], expires=time.time() + int(d.get("expires_in") or 3600))
    return d["access_token"]


def _sign_in_error(e: urllib.error.HTTPError) -> str:
    try:
        d = json.loads(e.read() or b"{}")
    except Exception:
        d = {}
    desc = (d.get("error_description") or "").split("\r\n")[0].split(" Trace ID")[0]
    codes = d.get("error_codes") or []
    hint = ("The tenant ID isn't right (no such tenant)." if 90002 in codes or 900023 in codes else
            "No app with that Application (client) ID in this tenant." if 700016 in codes else
            "The client secret is wrong. Copy the secret's Value, not its Secret ID." if 7000215 in codes else
            "The client secret has expired. Make a new one in Entra ID > App registrations > Certificates & secrets." if 7000222 in codes else
            f"Microsoft sign-in failed ({e.code}).")
    return f"{hint} {desc}".strip()[:600]


def _graph(db, url: str) -> dict:
    """GET one Graph URL (absolute, or a path under graph.microsoft.com). Retries throttling (429/503/504)."""
    if url.startswith("/"):
        url = GRAPH + url
    if not url.startswith(GRAPH + "/"):
        raise IntuneError("Refusing to follow a link away from graph.microsoft.com")
    for attempt in range(5):
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {_token_for(db)}", "Accept": "application/json"})
        try:
            with _open(req) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code in (429, 503, 504) and attempt < 4:
                try:
                    wait = float(e.headers.get("Retry-After") or 0)
                except (TypeError, ValueError):
                    wait = 0
                time.sleep(min(60, wait or 2 ** attempt * 2))
                continue
            if e.code == 401 and attempt == 0:
                _token.clear()
                continue
            raise IntuneError(_graph_error(e)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise IntuneError(f"Can't reach {GRAPH}: {getattr(e, 'reason', e)}. The server needs outbound HTTPS to graph.microsoft.com.") from None
    raise IntuneError("Microsoft Graph kept throttling the import. It will try again at the next run.")


def _graph_error(e: urllib.error.HTTPError) -> str:
    try:
        d = json.loads(e.read() or b"{}").get("error") or {}
        msg = d.get("message") or ""
    except Exception:
        msg = ""
    hint = {401: "Microsoft Graph refused the sign-in token.",
            403: f"The app isn't allowed to read Intune devices. Give it the {PERMISSION} application permission "
                 "and click Grant admin consent (Entra ID > App registrations > API permissions). The tenant also needs an Intune license.",
            404: "Not found in Microsoft Graph."}.get(e.code, f"Microsoft Graph answered {e.code}.")
    return f"{hint} {msg}".strip()[:600]


def _pages(db, url: str):
    while url:
        d = _graph(db, url)
        yield from d.get("value") or []
        url = d.get("@odata.nextLink")


# ------------------------------------------------------------------ calls
def test(db) -> str:
    _token.clear()
    _token_for(db)
    d = _graph(db, "/v1.0/deviceManagement/managedDevices?$select=id,deviceName&$top=1")
    first = (d.get("value") or [{}])[0].get("deviceName")
    out = ("Signed in to Microsoft Graph and read Intune managed devices" +
           (f" (first one: {first})." if first else ", but Intune returned none yet."))
    if get_setting(db, "intune:entra", "1") == "1":
        try:
            _graph(db, "/v1.0/devices?$select=id&$top=1")
            out += " Entra ID devices can be read too."
        except IntuneError:
            out += (f" Entra ID devices can't be read: add the {ENTRA_PERMISSION} application permission and grant admin consent,"
                    " or turn off the Entra ID option.")
    return out


def list_devices(db) -> list[dict]:
    return list(_pages(db, f"/v1.0/deviceManagement/managedDevices?$select={SELECT}"))


def list_entra_devices(db) -> list[dict]:
    """Every Entra ID device object (joined, hybrid joined, registered). Needs Device.Read.All."""
    return list(_pages(db, f"/v1.0/devices?$select={ENTRA_SELECT}&$top=999"))


_apps_api = {"v": "v1.0"}


def device_apps(db, intune_id: str) -> list[dict]:
    """Apps Intune detected on one device. Tries v1.0, then beta, which some tenants need for this call."""
    q = urllib.parse.quote(intune_id)
    try:
        return list(_pages(db, f"/{_apps_api['v']}/deviceManagement/managedDevices/{q}/detectedApps"))
    except IntuneError as e:
        if _apps_api["v"] == "beta" or "403" in str(e) or "isn't allowed" in str(e):
            raise
        _apps_api["v"] = "beta"
        return list(_pages(db, f"/beta/deviceManagement/managedDevices/{q}/detectedApps"))


# ------------------------------------------------------------------ helpers
def _dt(v) -> datetime | None:
    if not v or str(v).startswith("0001-"):
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _gb(v) -> float | None:
    try:
        n = int(v or 0)
    except (TypeError, ValueError):
        return None
    return round(n / 1024 ** 3, 1) if n > 0 else None


def norm_serial(s: str | None) -> str | None:
    s = (s or "").strip()
    if len(s) < 4 or s.lower() in JUNK_SERIALS or len(set(s.lower())) == 1:
        return None
    return s.upper()


def _s(v, n: int) -> str | None:
    v = (str(v).strip() if v is not None else "") or None
    return v[:n] if v else None


def apply_row(row: IntuneDevice, d: dict, now) -> None:
    row.name = _s(d.get("deviceName"), 255)
    row.azure_ad_device_id = _s(d.get("azureADDeviceId"), 64)
    if row.azure_ad_device_id == "00000000-0000-0000-0000-000000000000":
        row.azure_ad_device_id = None
    row.serial = _s(d.get("serialNumber"), 128)
    row.manufacturer = _s(d.get("manufacturer"), 128)
    row.model = _s(d.get("model"), 128)
    row.os = _s(d.get("operatingSystem"), 64)
    row.os_version = _s(d.get("osVersion"), 64)
    row.compliance = _s(d.get("complianceState"), 32)
    row.management_state = _s(d.get("managementState"), 32)
    row.management_agent = _s(d.get("managementAgent"), 64)
    row.owner_type = _s(d.get("managedDeviceOwnerType"), 16)
    row.enrolled = _dt(d.get("enrolledDateTime"))
    row.last_sync = _dt(d.get("lastSyncDateTime"))
    row.user_upn = _s(d.get("userPrincipalName"), 255)
    row.user_name = _s(d.get("userDisplayName"), 255)
    row.user_email = _s(d.get("emailAddress"), 255)
    row.encrypted = d.get("isEncrypted") if isinstance(d.get("isEncrypted"), bool) else None
    row.jailbroken = _s(d.get("jailBroken"), 16)
    row.storage_total_gb = _gb(d.get("totalStorageSpaceInBytes"))
    row.storage_free_gb = _gb(d.get("freeStorageSpaceInBytes"))
    row.ram_gb = _gb(d.get("physicalMemoryInBytes"))
    row.wifi_mac = norm_mac(d.get("wiFiMacAddress"))
    row.ethernet_mac = norm_mac(d.get("ethernetMacAddress"))
    row.imei = _s(d.get("imei"), 32)
    row.phone = _s(d.get("phoneNumber"), 32)
    row.category = _s(d.get("deviceCategoryDisplayName"), 128)
    row.enrollment_profile = _s(d.get("enrollmentProfileName"), 255)
    row.seen = now


class Matcher:
    """Finds the computer an Intune device is. Built once per import."""

    def __init__(self, db):
        self.ids = set()
        self.by_name: dict[str, int] = {}
        serials: dict[str, list[int]] = {}
        for did, host, serial in db.execute(select(Device.id, Device.hostname, Device.serial)):
            self.ids.add(did)
            self.by_name[host.upper()] = did
            s = norm_serial(serial)
            if s:
                serials.setdefault(s, []).append(did)
        self.by_serial = {s: v[0] for s, v in serials.items() if len(v) == 1}
        self.by_mac: dict[str, int] = {}
        for did, mac in db.execute(select(DeviceNic.device_id, DeviceNic.mac)):
            m = norm_mac(mac)
            if m:
                self.by_mac.setdefault(m, did)

    def find(self, row: IntuneDevice) -> tuple[int | None, str | None]:
        if row.device_id in self.ids:
            return row.device_id, row.match_method
        s = norm_serial(row.serial)
        if s and s in self.by_serial:
            return self.by_serial[s], "serial"
        h = norm_host(row.name)
        if h and h in self.by_name:
            return self.by_name[h], "name"
        for m in (row.ethernet_mac, row.wifi_mac):
            if m and m in self.by_mac:
                return self.by_mac[m], "mac"
        return None, None


def _fill(dev: Device, row: IntuneDevice) -> list[str]:
    """Fill the computer's blank hardware fields from Intune. Never overwrites what a scan or the agent found."""
    out = []
    for attr, val, label in (("serial", norm_serial(row.serial) and row.serial, "serial"),
                             ("manufacturer", row.manufacturer, "manufacturer"), ("model", row.model, "model"),
                             ("ram_gb", row.ram_gb, "RAM")):
        if val and not getattr(dev, attr):
            setattr(dev, attr, val)
            out.append(label)
    return out


# ------------------------------------------------------------------ import
def import_devices(db, who: str = "schedule") -> str:
    """One full import. Returns a one-line summary; raises IntuneError when Graph can't be read."""
    from .ingest import log_change
    if not _busy.acquire(blocking=False):
        raise IntuneError("An Intune import is already running.")
    run = CollectorRun(collector="intune", started=utcnow())
    db.add(run)
    db.commit()
    try:
        msg = _import(db, log_change)
        run.ok, run.message = True, msg
    except Exception as exc:
        db.rollback()
        msg = str(exc) if isinstance(exc, IntuneError) else f"{type(exc).__name__}: {exc}"
        if not isinstance(exc, IntuneError):
            log.exception("intune import")
        run.ok, run.message = False, msg[:2000]
        _finish(db, run, False, msg)
        raise IntuneError(msg) from None
    finally:
        _busy.release()
    _finish(db, run, True, msg)
    return msg


def _finish(db, run, ok: bool, msg: str) -> None:
    from . import instance
    run.finished = utcnow()
    run.ran_by = instance.ran_by()
    db.add(run)
    set_setting(db, "intune:last_run", utcnow().isoformat(timespec="seconds"))
    set_setting(db, "intune:last_ok", "1" if ok else "0")
    set_setting(db, "intune:last_result", msg[:1000])
    db.commit()


def _import(db, log_change) -> str:
    now = utcnow()
    listed = list_devices(db)
    fill = get_setting(db, "intune:fill", "1") == "1"
    create = get_setting(db, "intune:create", "0") == "1"
    want_apps = get_setting(db, "intune:apps", "1") == "1"
    rows = {r.intune_id: r for r in db.scalars(select(IntuneDevice))}
    matcher = Matcher(db)
    taken: dict[int, str] = {}        # computer id -> intune id already linked to it in this import
    how = {"serial": 0, "name": 0, "mac": 0, "created": 0}
    unmatched = filled = 0
    seen_ids = set()
    for d in listed:
        iid = _s(d.get("id"), 64)
        if not iid or iid in seen_ids:
            continue
        seen_ids.add(iid)
        row = rows.get(iid)
        if row is None:
            row = rows[iid] = IntuneDevice(intune_id=iid)
            db.add(row)
        apply_row(row, d, now)
        did, method = matcher.find(row)
        dup = False
        if did is not None and did in taken and taken[did] != iid:
            # two Intune records for one PC (re-enrolled): keep the one that synced last on the computer
            other = rows[taken[did]]
            if (other.last_sync or datetime.min) >= (row.last_sync or datetime.min):
                did, method, dup = None, None, True
            else:
                how[other.match_method or "name"] = how.get(other.match_method or "name", 1) - 1
                other.device_id, other.match_method = None, None
                unmatched += 1
        if did is None and not dup and create and (row.os or "").lower().startswith("windows") and HOST_RE.match(row.name or "") \
                and (row.owner_type or "company") != "personal" and norm_host(row.name) not in matcher.by_name:
            host = norm_host(row.name)
            dev = Device(hostname=host, manufacturer=row.manufacturer, model=row.model,
                         serial=row.serial if norm_serial(row.serial) else None, ram_gb=row.ram_gb, first_seen=now)
            db.add(dev)
            db.flush()
            log_change(db, dev, "intune", f"Added from Intune ({row.name}, {row.user_upn or 'no primary user'})")
            matcher.ids.add(dev.id)
            matcher.by_name[host] = dev.id
            did, method = dev.id, "created"
        if did is None:
            if row.device_id is not None:
                row.device_id, row.match_method = None, None
            unmatched += 1
            continue
        if row.device_id != did:
            dev = db.get(Device, did)
            log_change(db, dev, "intune", f"Linked to Intune device {row.name} by {method}")
        row.device_id, row.match_method = did, method
        taken[did] = iid
        how[method or "name"] = how.get(method or "name", 0) + 1
        if fill:
            dev = db.get(Device, did)
            got = _fill(dev, row)
            if got:
                filled += 1
                log_change(db, dev, "intune", "From Intune: " + ", ".join(f"{g} {getattr(dev, a)}" for g, a in
                           (("serial", "serial"), ("manufacturer", "manufacturer"), ("model", "model"), ("RAM", "ram_gb"))
                           if g in got))
    removed = 0
    for iid, row in list(rows.items()):
        if iid not in seen_ids:
            db.delete(row)
            del rows[iid]
            removed += 1
    db.commit()

    entra_msg = None
    if get_setting(db, "intune:entra", "1") == "1":
        try:
            entra_msg = import_entra(db, now)
        except IntuneError as e:
            db.rollback()
            entra_msg = ("Entra ID devices not read: " + str(e).replace(f"Give it the {PERMISSION}", f"Give it the {ENTRA_PERMISSION}")
                         .replace("Intune devices", "Entra ID devices"))

    apps_read, apps_left, apps_err = 0, 0, None
    if want_apps:
        todo = sorted((r for r in rows.values() if r.last_sync and r.apps_for_sync != r.last_sync),
                      key=lambda r: (r.device_id is None, r.apps_for_sync is not None, r.name or ""))
        for row in todo:
            if apps_read >= APPS_PER_RUN:
                apps_left = len(todo) - apps_read
                break
            try:
                apps = device_apps(db, row.intune_id)
            except IntuneError as e:
                apps_err = str(e)
                apps_left = len(todo) - apps_read
                break
            row.apps.clear()
            seen = set()
            for a in apps:
                name = _s(a.get("displayName"), 255)
                ver = _s(a.get("version"), 128)
                if not name or (name, ver) in seen:
                    continue
                seen.add((name, ver))
                size = a.get("sizeInByte")
                row.apps.append(IntuneApp(name=name, version=ver, publisher=_s(a.get("publisher"), 255),
                                          size_mb=round(size / 1024 ** 2, 1) if isinstance(size, (int, float)) and size > 0 else None))
            row.apps_for_sync = row.last_sync
            apps_read += 1
            if apps_read % 50 == 0:
                db.commit()
        db.commit()

    linked = sum(how.values())
    parts = [f"{len(seen_ids)} Intune devices: {linked} linked to computers"]
    label = {"serial": "serial number", "name": "name", "mac": "MAC address"}
    detail = ", ".join(f"{n} by {label.get(k, k)}" if k != "created" else f"{n} added to the computers" for k, n in how.items() if n)
    if detail:
        parts[0] += f" ({detail})"
    parts.append(f"{unmatched} not matched")
    if filled:
        parts.append(f"blank hardware fields filled on {filled}")
    if removed:
        parts.append(f"{removed} no longer in Intune removed")
    if want_apps:
        parts.append(f"apps read for {apps_read} device{'s' if apps_read != 1 else ''}"
                     + (f", {apps_left} left for the next run" if apps_left else ""))
    msg = ", ".join(parts) + "."
    if entra_msg:
        msg += " " + entra_msg
    if apps_err:
        msg += f" Reading apps stopped: {apps_err}"
    return msg


def apply_entra(row: EntraDevice, d: dict, now) -> None:
    row.entra_device_id = _s(d.get("deviceId"), 64)
    row.name = _s(d.get("displayName"), 255)
    row.os = _s(d.get("operatingSystem"), 64)
    row.os_version = _s(d.get("operatingSystemVersion"), 64)
    row.trust_type = _s(d.get("trustType"), 32)
    row.managed = d.get("isManaged") if isinstance(d.get("isManaged"), bool) else None
    row.compliant = d.get("isCompliant") if isinstance(d.get("isCompliant"), bool) else None
    row.enabled = d.get("accountEnabled") if isinstance(d.get("accountEnabled"), bool) else None
    row.manufacturer = _s(d.get("manufacturer"), 128)
    row.model = _s(d.get("model"), 128)
    row.profile_type = _s(d.get("profileType"), 32)
    row.last_sign_in = _dt(d.get("approximateLastSignInDateTime"))
    row.registered = _dt(d.get("registrationDateTime"))
    row.seen = now


def import_entra(db, now) -> str:
    """Read every Entra ID device and link it to a computer: through the Intune record with the same Entra device ID
    when that one is linked, else by computer name (hybrid-joined PCs are named like their AD computer account).
    Devices no longer in Entra ID are removed. Returns one sentence for the import summary."""
    listed = list_entra_devices(db)
    rows = {r.object_id: r for r in db.scalars(select(EntraDevice))}
    via_intune = {i.azure_ad_device_id.lower(): i.device_id for i in db.scalars(
        select(IntuneDevice).where(IntuneDevice.device_id.is_not(None), IntuneDevice.azure_ad_device_id.is_not(None)))}
    by_name = {h.upper(): did for did, h in db.execute(select(Device.id, Device.hostname))}
    seen, linked, stale = set(), 0, 0
    for d in listed:
        oid = _s(d.get("id"), 64)
        if not oid or oid in seen:
            continue
        seen.add(oid)
        row = rows.get(oid)
        if row is None:
            row = rows[oid] = EntraDevice(object_id=oid)
            db.add(row)
        apply_entra(row, d, now)
        did, how = via_intune.get((row.entra_device_id or "").lower()), "intune"
        if did is None:
            did, how = by_name.get(norm_host(row.name) or ""), "name"
        row.device_id, row.match_method = (did, how) if did else (None, None)
        linked += did is not None
        if not row.last_sign_in or (now - row.last_sign_in).days >= STALE_DAYS:
            stale += 1
        if len(seen) % 2000 == 0:
            db.flush()
    gone = [r for oid, r in rows.items() if oid not in seen]
    for r in gone:
        db.delete(r)
    db.commit()
    return (f"Entra ID: {len(seen)} devices, {linked} linked to computers, {stale} stale (no sign-in for {STALE_DAYS} days)"
            + (f", {len(gone)} no longer in Entra ID removed" if gone else "") + ".")


def tick() -> None:
    """Called by the scheduler loop: runs an import in the background when one is due."""
    from .db import SessionLocal
    with SessionLocal() as db:
        if not due(db):
            return
    start("schedule")


def start(who: str) -> bool:
    """Starts an import in a background thread. False if one is already running."""
    from .db import SessionLocal
    if _busy.locked():
        return False

    def go():
        try:
            with SessionLocal() as db:
                log.info("Intune import: %s", import_devices(db, who))
        except IntuneError as e:
            log.warning("Intune import: %s", e)
        except Exception:
            log.exception("Intune import")
    threading.Thread(target=go, daemon=True, name="intune-import").start()
    return True


# ------------------------------------------------------------------ what the pages show
def for_device(db, device_id: int) -> dict | None:
    row = db.scalar(select(IntuneDevice).where(IntuneDevice.device_id == device_id).order_by(IntuneDevice.last_sync.desc()).limit(1))
    if row is None:
        return None
    out = row_out(row)
    out["apps"] = [{"name": a.name, "version": a.version, "publisher": a.publisher, "size_mb": a.size_mb}
                   for a in sorted(row.apps, key=lambda a: (a.name.lower(), a.version or ""))]
    return out


FIELDS = ["name", "compliance", "os", "os_version", "serial", "manufacturer", "model", "user_upn", "user_name", "user_email",
          "owner_type", "management_state", "management_agent", "enrolled", "last_sync", "encrypted", "jailbroken",
          "storage_total_gb", "storage_free_gb", "ram_gb", "wifi_mac", "ethernet_mac", "imei", "phone", "category",
          "enrollment_profile", "azure_ad_device_id", "match_method", "intune_id"]


ENTRA_FIELDS = ["name", "os", "os_version", "trust_type", "managed", "compliant", "enabled", "manufacturer", "model",
                "profile_type", "last_sign_in", "registered", "entra_device_id", "object_id", "match_method"]


def entra_out(row: EntraDevice) -> dict:
    out = {f: getattr(row, f) for f in ENTRA_FIELDS}
    for k, v in out.items():
        if isinstance(v, datetime):
            out[k] = v.isoformat(sep=" ", timespec="seconds")
    out["join"] = {"AzureAd": "Entra joined", "ServerAd": "Hybrid joined", "Workplace": "Registered"}.get(row.trust_type, row.trust_type)
    return out


def row_out(row: IntuneDevice) -> dict:
    out = {}
    for f in FIELDS:
        v = getattr(row, f)
        out[f] = v.isoformat(sep=" ", timespec="seconds") if isinstance(v, datetime) else v
    return out
