"""Printer discovery probes, one per protocol. Each returns evidence dicts for printerid.merge() (see printerid.py).

All are read-only and short (a few seconds at most per address):

  ports    TCP connect to 9100 (JetDirect raw), 515 (LPD), 631 (IPP), 80, 443, 21, 22, 23, 25
  ipp      IPP Get-Printer-Attributes on 631: make and model, IEEE 1284 device ID (serial), UUID, location, state and
           state reasons, marker (toner/ink) names, colours and levels. Gives status and toner without SNMP.
  mdns     Bonjour / DNS-SD: a unicast mDNS query to the address (port 5353) for _ipp, _ipps, _printer (LPD),
           _pdl-datastream (9100), _scanner and _uscan services, reading the TXT records (ty, product, usb_MFG,
           usb_MDL, UUID, note) -- plus a multicast browse of the server's own subnet once per run (browse()).
  pjl      JetDirect port 9100: "@PJL INFO ID" (model) and "@PJL INFO STATUS" (front panel), wrapped in PJL
           Universal Exit Language so nothing prints. Skipped for label printers (Zebra and other non-PJL makers),
           which may print what they're sent.
  http(s)  GET / on 80 and 443 (one redirect followed): Server header and page title, e.g. "HP HTTP Server",
           "Web Image Monitor", "Command Center RX", "MX-3071".
  ssdp     UPnP: a unicast M-SEARCH to the address on UDP 1900, then its device description XML (manufacturer,
           modelName, serialNumber, friendlyName, UDN).
  ssh, telnet, ftp, smtp   the banner each service sends on connect (often the model on Sharp, Xerox, Ricoh).

WMI (Win32_Printer + Win32_TCPIPPrinterPort on Windows print servers, over the scan's WinRM credentials) is in
wmi_queues(), since it runs once per print server rather than per address.
"""
from __future__ import annotations

import asyncio
import html
import logging
import re
import socket
import ssl
import struct
from urllib.parse import urljoin, urlparse

from . import printerid as pid

log = logging.getLogger(__name__)

PORTS = (9100, 515, 631, 80, 443, 21, 22, 23, 25)
PORT_WEIGHT = {9100: 25, 515: 15, 631: 15}
CONNECT_TIMEOUT = 1.5
READ_TIMEOUT = 3.0
NO_PJL = {"Zebra", "Sato", "TSC", "Honeywell"}      # label printers: raw text on 9100 may be printed
MDNS_SERVICES = ("_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local", "_pdl-datastream._tcp.local",
                 "_uscan._tcp.local", "_scanner._tcp.local")
MDNS_PRINT = {"_ipp", "_ipps", "_printer", "_pdl-datastream"}
REMAP: dict[int, int] = {}          # tests: well-known port -> the port a fake printer listens on


# ------------------------------------------------------------------ helpers
async def _open(ip: str, port: int, timeout: float = CONNECT_TIMEOUT, tls: bool = False):
    port = REMAP.get(port, port)
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE          # printers use self-signed certificates; we only read their page
    return await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)


async def _read(r: asyncio.StreamReader, limit: int = 65536, timeout: float = READ_TIMEOUT, until: bytes | None = None) -> bytes:
    buf = b""
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while len(buf) < limit:
        left = end - loop.time()
        if left <= 0:
            break
        try:
            chunk = await asyncio.wait_for(r.read(4096), left)
        except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
            break
        if not chunk:
            break
        buf += chunk
        if until and until in buf:
            break
    return buf


def _close(w) -> None:
    try:
        w.close()
    except Exception:
        pass


async def open_ports(ip: str, ports=PORTS) -> set[int]:
    async def one(p):
        try:
            _, w = await _open(ip, p)
            _close(w)
            return p
        except Exception:
            return None
    return {p for p in await asyncio.gather(*(one(p) for p in ports)) if p}


def ports_evidence(ip: str, ports: set[int]) -> dict | None:
    if not ports:
        return None
    miss = 1.0
    for p in ports:
        miss *= 1 - PORT_WEIGHT.get(p, 0) / 100
    names = {9100: "9100 (JetDirect)", 515: "515 (LPD)", 631: "631 (IPP)"}
    return {"source": "ports", "ip": ip, "printer": round((1 - miss) * 100),
            "detail": "open: " + ", ".join(names.get(p, str(p)) for p in sorted(ports, key=lambda p: (p not in names, -p if p in names else p)))}


# ------------------------------------------------------------------ IPP
IPP_ATTRS = ("printer-make-and-model", "printer-device-id", "printer-info", "printer-name", "printer-location",
             "printer-uuid", "printer-state", "printer-state-reasons", "printer-state-message", "marker-names",
             "marker-levels", "marker-colors", "marker-types", "marker-high-levels", "marker-low-levels",
             "printer-firmware-string-version", "printer-more-info", "printer-dns-sd-name")


def ipp_request(uri: str, attrs=IPP_ATTRS, req_id: int = 1) -> bytes:
    def attr(tag: int, name: str, value: str) -> bytes:
        n, v = name.encode(), value.encode()
        return bytes([tag]) + struct.pack(">H", len(n)) + n + struct.pack(">H", len(v)) + v
    body = b"\x01\x01" + struct.pack(">HI", 0x000B, req_id) + b"\x01"       # IPP 1.1, Get-Printer-Attributes
    body += attr(0x47, "attributes-charset", "utf-8") + attr(0x48, "attributes-natural-language", "en")
    body += attr(0x45, "printer-uri", uri)
    for i, a in enumerate(attrs):
        body += attr(0x44, "requested-attributes" if i == 0 else "", a)
    return body + b"\x03"


def ipp_parse(data: bytes) -> dict:
    """Attributes of an IPP response: {name: value or [values]}; integers/enums as int, text as str."""
    if len(data) < 9:
        raise ValueError("short IPP response")
    status = struct.unpack(">H", data[2:4])[0]
    out: dict = {"_status": status}
    i, last = 8, None
    while i < len(data):
        tag = data[i]
        i += 1
        if tag == 0x03:
            break
        if tag < 0x10:
            continue                                  # a group delimiter
        if i + 2 > len(data):
            break
        nl = struct.unpack(">H", data[i:i + 2])[0]
        name = data[i + 2:i + 2 + nl].decode("utf-8", "replace")
        i += 2 + nl
        vl = struct.unpack(">H", data[i:i + 2])[0]
        raw = data[i + 2:i + 2 + vl]
        i += 2 + vl
        if tag in (0x21, 0x23) and vl == 4:
            val = struct.unpack(">i", raw)[0]
        elif tag == 0x22 and vl == 1:
            val = bool(raw[0])
        elif 0x30 <= tag <= 0x4F or tag in (0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49):
            val = raw.decode("utf-8", "replace")
        else:
            val = raw
        if name:
            last = name
            out[name] = val
        elif last:                                    # an additional value of the previous attribute
            prev = out[last]
            out[last] = (prev if isinstance(prev, list) else [prev]) + [val]
    return out


def _list(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


IPP_REASON_BITS = {"media-empty": "No paper", "media-needed": "No paper", "media-low": "Low paper", "media-jam": "Jammed",
                   "toner-low": "Low toner", "toner-empty": "No toner", "marker-supply-low": "Low toner",
                   "marker-supply-empty": "No toner", "door-open": "Door open", "cover-open": "Door open",
                   "interlock-open": "Door open", "offline": "Offline", "shutdown": "Offline",
                   "input-tray-missing": "Input tray missing", "output-tray-missing": "Output tray missing",
                   "marker-waste-almost-full": "Output bin nearly full", "output-area-almost-full": "Output bin nearly full",
                   "output-area-full": "Output bin full", "marker-waste-full": "Supply missing",
                   "spool-area-full": "Service requested", "fuser-over-temp": "Service requested",
                   "fuser-under-temp": "Service requested", "other-error": "Service requested"}
IPP_MARKER_KIND = {"toner": 3, "toner-cartridge": 21, "ink-cartridge": 6, "ink": 5, "ink-ribbon": 7, "ribbon-wax": 7,
                   "waste-toner": 4, "waste-ink": 8, "opc": 9, "developer": 10, "fuser": 15, "fuser-oil": 11,
                   "cleaner-unit": 18, "transfer-unit": 20, "staples": 32}
HEX_COLOR = {"#000000": "black", "#00ffff": "cyan", "#ff00ff": "magenta", "#ffff00": "yellow"}


def ipp_printer(attrs: dict) -> dict:
    """Status, supplies and identity from IPP attributes, in the shape printers.read() returns for SNMP."""
    from . import printers
    names = _list(attrs.get("marker-names"))
    levels = _list(attrs.get("marker-levels"))
    colors = _list(attrs.get("marker-colors"))
    types = _list(attrs.get("marker-types"))
    supplies = []
    for n, name in enumerate(names):
        lv = levels[n] if n < len(levels) and isinstance(levels[n], int) else None
        kind = IPP_MARKER_KIND.get(str(types[n]) if n < len(types) else "", 0) or None
        col = HEX_COLOR.get(str(colors[n]).lower(), "") if n < len(colors) else ""
        supplies.append(printers.supply(str(name), kind, 4 if kind in (4, 8) else 3, lv, 100, col))
    reasons = [str(r) for r in _list(attrs.get("printer-state-reasons"))]
    bits = []
    for r in reasons:
        base = re.sub(r"-(report|warning|error)$", "", r)
        b = IPP_REASON_BITS.get(base)
        if b and not r.endswith("-report") and b not in bits:
            bits.append(b)
    state = {3: "idle", 4: "printing", 5: "stopped"}.get(attrs.get("printer-state"))
    alerts = [{"severity": 3 if r.endswith("-error") else 4, "code": None, "text": r}
              for r in reasons if r not in ("none",) and not r.endswith("-report")
              and re.sub(r"-(report|warning|error)$", "", r) not in IPP_REASON_BITS]
    dev = pid.parse_device_id(attrs.get("printer-device-id"))
    return {"name": attrs.get("printer-name") or attrs.get("printer-info") or "", "model": attrs.get("printer-make-and-model") or dev.get("model") or "",
            "serial": dev.get("serial") or "", "device_status": 5 if attrs.get("printer-state") == 5 and bits else None,
            "state": state, "errors": bits, "supplies": supplies, "alerts": alerts,
            "display": str(attrs.get("printer-state-message") or "")[:500], "page_count": None, "mac": None}


async def probe_ipp(ip: str, tls: bool = False) -> dict | None:
    for path in ("/ipp/print", "/ipp", "/printers/ipp", "/"):
        try:
            r, w = await _open(ip, 631, tls=tls)
        except Exception:
            return None
        try:
            body = ipp_request(f"ipp://{ip}:631{path}")
            head = (f"POST {path} HTTP/1.1\r\nHost: {ip}:631\r\nContent-Type: application/ipp\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
            w.write(head + body)
            await w.drain()
            data = await _read(r, 262144)
        except Exception:
            data = b""
        finally:
            _close(w)
        if b"\r\n\r\n" not in data:
            continue
        hdr, payload = data.split(b"\r\n\r\n", 1)
        if b" 200 " not in hdr.split(b"\r\n", 1)[0] + b" ":
            if b" 426 " in hdr[:20] and not tls:
                return await probe_ipp(ip, tls=True)   # "upgrade required": IPP over TLS on the same port
            continue
        if b"chunked" in hdr.lower():
            payload = _dechunk(payload)
        try:
            attrs = ipp_parse(payload)
        except Exception:
            continue
        if attrs.get("_status", 0x400) >= 0x400 or not (attrs.get("printer-make-and-model") or attrs.get("printer-state")):
            continue
        dev = pid.parse_device_id(attrs.get("printer-device-id"))
        mm = attrs.get("printer-make-and-model") or dev.get("model")
        p = ipp_printer(attrs)
        state = p["state"] or "?"
        return {"source": "ipp", "ip": ip, "printer": 70, "vendor": pid.canon_vendor(f"{dev.get('mfg', '')} {mm}"),
                "model": mm, "serial": dev.get("serial"), "uuid": attrs.get("printer-uuid"),
                "name": attrs.get("printer-dns-sd-name") or attrs.get("printer-name") or attrs.get("printer-info"),
                "location": attrs.get("printer-location") or None,
                "detail": f"IPP {path}: {mm}, {state}" + (f" ({', '.join(p['errors'])})" if p["errors"] else ""),
                "status": p}
    return None


def _dechunk(b: bytes) -> bytes:
    out = b""
    while b:
        line, _, rest = b.partition(b"\r\n")
        try:
            n = int(line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return out + b
        if n == 0:
            break
        out, b = out + rest[:n], rest[n + 2:]
    return out


# ------------------------------------------------------------------ JetDirect / PJL
UEL = b"\x1b%-12345X"


def pjl_parse(text: str) -> dict:
    out = {}
    m = re.search(r"@PJL INFO ID\s*\r?\n\s*\"?([^\"\r\n\x0c]+)", text)
    if m:
        out["model"] = m.group(1).strip()
    m = re.search(r"DISPLAY\s*=\s*\"([^\"]*)\"", text)
    if m:
        out["display"] = m.group(1).strip()
    m = re.search(r"CODE\s*=\s*(\d+)", text)
    if m:
        out["code"] = int(m.group(1))
    m = re.search(r"ONLINE\s*=\s*(\w+)", text)
    if m:
        out["online"] = m.group(1).upper() == "TRUE"
    return out


async def probe_pjl(ip: str) -> dict | None:
    try:
        r, w = await _open(ip, 9100)
    except Exception:
        return None
    try:
        w.write(UEL + b"@PJL\r\n@PJL INFO ID\r\n@PJL INFO STATUS\r\n" + UEL)
        await w.drain()
        data = await _read(r, 8192, timeout=READ_TIMEOUT, until=b"ONLINE")
    except Exception:
        data = b""
    finally:
        _close(w)
    p = pjl_parse(data.decode("latin-1", "replace"))
    if not p.get("model"):
        return None
    st = f", panel \"{p['display']}\"" if p.get("display") else ""
    return {"source": "pjl", "ip": ip, "printer": 75, "vendor": pid.canon_vendor(p["model"]), "model": p["model"],
            "detail": f"PJL INFO ID: {p['model']}{st}", "display": p.get("display")}


# ------------------------------------------------------------------ HTTP / HTTPS
def page_info(headers: str, body: str) -> dict:
    server = ""
    m = re.search(r"^server:\s*(.+)$", headers, re.I | re.M)
    if m:
        server = m.group(1).strip()
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:200]
    return {"server": server, "title": title}


async def _get(ip: str, port: int, tls: bool, path: str = "/") -> tuple[str, str, str | None]:
    r, w = await _open(ip, port, tls=tls)
    try:
        w.write(f"GET {path} HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetInventory\r\nAccept: text/html,*/*\r\n"
                f"Connection: close\r\n\r\n".encode())
        await w.drain()
        data = await _read(r, 131072)
    finally:
        _close(w)
    text = data.decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    loc = None
    first = head.split("\r\n", 1)[0]
    if re.search(r" 30[1278] ", first):
        m = re.search(r"^location:\s*(\S+)", head, re.I | re.M)
        loc = m.group(1) if m else None
    if not loc:
        m = re.search(r"<meta[^>]+http-equiv=.?refresh[^>]+url=([^\"'>\s]+)", body, re.I)
        loc = m.group(1) if m else None
        if not loc:
            m = re.search(r"(?:window\.)?location(?:\.href)?\s*=\s*[\"']([^\"']+)[\"']", body)
            loc = m.group(1) if m and len(body) < 4000 else None
    return head, body, loc


async def probe_http(ip: str, tls: bool) -> dict | None:
    port = 443 if tls else 80
    try:
        head, body, loc = await _get(ip, port, tls)
        if loc:
            u = urlparse(urljoin(f"{'https' if tls else 'http'}://{ip}/", loc))
            if u.hostname in (ip, None) and (u.scheme == ("https" if tls else "http")):
                h2, b2, _ = await _get(ip, port, tls, (u.path or "/") + (f"?{u.query}" if u.query else ""))
                head, body = head + "\r\n" + h2, b2 or body
    except Exception:
        return None
    info = page_info(head, body)
    words = pid.printer_words(f"{info['server']} {info['title']}") or pid.printer_words(body[:20000])
    vendor = pid.canon_vendor(f"{info['server']} {info['title']}") or (pid.canon_vendor(body[:5000]) if words else None)
    model = pid.model_in_text(info["title"]) or pid.model_in_text(info["server"]) or pid.model_in_text(body[:20000])
    if not (words or model):
        return {"source": "https" if tls else "http", "ip": ip, "printer": 0,
                "detail": f"web page: {info['title'] or '(no title)'}" + (f", server {info['server']}" if info["server"] else "")}
    weight = 45 if (model and words) else 35 if words else 25
    return {"source": "https" if tls else "http", "ip": ip, "printer": weight, "vendor": vendor, "model": model,
            "detail": f"web page \"{info['title'] or '(no title)'}\"" + (f", server {info['server']}" if info["server"] else "")}


# ------------------------------------------------------------------ banners: SSH, Telnet, FTP, SMTP
def strip_telnet(b: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(b):
        if b[i] == 0xFF and i + 1 < len(b):
            i += 3 if b[i + 1] in (0xFB, 0xFC, 0xFD, 0xFE) else 2
            continue
        out.append(b[i])
        i += 1
    return bytes(out)


async def probe_banner(ip: str, port: int) -> dict | None:
    src = {22: "ssh", 23: "telnet", 21: "ftp", 25: "smtp"}[port]
    try:
        r, w = await _open(ip, port)
    except Exception:
        return None
    try:
        data = await _read(r, 2048, timeout=2.0, until=b"\n" if port != 23 else None)
        if port == 23:
            data = strip_telnet(data)
    finally:
        _close(w)
    text = re.sub(r"[^\x20-\x7e\n]", " ", data.decode("latin-1", "replace")).strip()
    if not text:
        return None
    line = re.sub(r"\s+", " ", text)[:200]
    words = pid.printer_words(text)
    model = pid.model_in_text(text)
    vendor = pid.canon_vendor(text)
    if not (words or model or (vendor and pid.printer_maker(vendor))):
        return {"source": src, "ip": ip, "printer": 0, "detail": f"{src.upper()} banner: {line}"}
    return {"source": src, "ip": ip, "printer": 40 if (model or words) else 20, "vendor": vendor, "model": model,
            "detail": f"{src.upper()} banner: {line}"}


# ------------------------------------------------------------------ SSDP / UPnP
def ssdp_search() -> bytes:
    return ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
            "ST: ssdp:all\r\n\r\n").encode()


class _Udp(asyncio.DatagramProtocol):
    def __init__(self):
        self.got: list[tuple[bytes, tuple]] = []

    def datagram_received(self, data, addr):
        self.got.append((data, addr))

    def error_received(self, exc):
        pass


async def _udp_ask(ip: str, port: int, payload: bytes, wait: float = 2.0) -> list[bytes]:
    loop = asyncio.get_running_loop()
    try:
        tr, proto = await loop.create_datagram_endpoint(_Udp, remote_addr=(ip, REMAP.get(port, port)))
    except Exception:
        return []
    try:
        tr.sendto(payload)
        await asyncio.sleep(wait)
        return [d for d, _ in proto.got]
    finally:
        tr.close()


def upnp_description(xml: str) -> dict:
    def tag(t):
        m = re.search(rf"<{t}>\s*([^<]*?)\s*</{t}>", xml, re.I)
        return html.unescape(m.group(1)).strip() if m else None
    return {"device_type": tag("deviceType"), "manufacturer": tag("manufacturer"), "model": tag("modelName"),
            "model_number": tag("modelNumber"), "serial": tag("serialNumber"), "name": tag("friendlyName"),
            "udn": tag("UDN"), "presentation": tag("presentationURL")}


async def probe_ssdp(ip: str) -> dict | None:
    replies = await _udp_ask(ip, 1900, ssdp_search(), 1.5)
    locs = []
    for d in replies:
        m = re.search(rb"^location:\s*(\S+)", d, re.I | re.M)
        if m:
            locs.append(m.group(1).decode("latin-1"))
    sts = " ".join(d.decode("latin-1", "replace") for d in replies)
    for loc in dict.fromkeys(locs):
        u = urlparse(loc)
        if u.hostname != ip:
            continue
        try:
            head, body, _ = await _get(ip, u.port or (443 if u.scheme == "https" else 80), u.scheme == "https",
                                       (u.path or "/") + (f"?{u.query}" if u.query else ""))
        except Exception:
            continue
        d = upnp_description(body)
        if not (d["manufacturer"] or d["model"]):
            continue
        is_prn = "printer" in (d["device_type"] or "").lower() or "printer" in sts.lower()
        model = " ".join(x for x in (d["model"], d["model_number"]) if x and (not d["model"] or x not in d["model"]))
        vendor = pid.canon_vendor(f"{d['manufacturer']} {model}")
        return {"source": "ssdp", "ip": ip, "printer": 60 if is_prn else (25 if pid.printer_maker(vendor) else 0),
                "vendor": vendor, "model": model or None, "serial": d["serial"], "name": d["name"], "uuid": d["udn"],
                "detail": f"UPnP {d['device_type'] or 'device'}: {d['manufacturer'] or ''} {model}".strip()}
    if replies and "printer" in sts.lower():
        return {"source": "ssdp", "ip": ip, "printer": 50, "detail": "answers UPnP as a printer"}
    return None


# ------------------------------------------------------------------ mDNS / DNS-SD (Bonjour)
def dns_query(names, qtype: int = 12, unicast: bool = True) -> bytes:
    """A DNS question packet (PTR = 12, ANY = 255); the QU bit asks for a unicast reply."""
    out = struct.pack(">HHHHHH", 0, 0, len(names), 0, 0, 0)
    for n in names:
        for label in n.strip(".").split("."):
            out += bytes([len(label)]) + label.encode()
        out += b"\x00" + struct.pack(">HH", qtype, 0x8001 if unicast else 1)
    return out


def _name(data: bytes, i: int, depth: int = 0) -> tuple[str, int]:
    labels, end = [], None
    while i < len(data) and depth < 20:
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | data[i + 1]
            if end is None:
                end = i + 2
            i, depth = ptr, depth + 1
            continue
        labels.append(data[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return ".".join(labels), (end if end is not None else i)


def dns_parse(data: bytes) -> list[dict]:
    """Every record in a DNS/mDNS packet: {"name", "type", "data"}: PTR target, SRV (port, target), TXT {k: v}, A ip."""
    if len(data) < 12:
        return []
    qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    i = 12
    for _ in range(qd):
        _, i = _name(data, i)
        i += 4
    out = []
    for _ in range(an + ns + ar):
        if i + 10 > len(data):
            break
        name, i = _name(data, i)
        typ, _, _, ln = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        rd = data[i:i + ln]
        if typ == 12:
            val = _name(data, i)[0]
        elif typ == 33 and ln >= 6:
            val = {"port": struct.unpack(">H", rd[4:6])[0], "target": _name(data, i + 6)[0]}
        elif typ == 16:
            val, j = {}, 0
            while j < len(rd):
                n = rd[j]
                s = rd[j + 1:j + 1 + n].decode("utf-8", "replace")
                k, _, v = s.partition("=")
                if k:
                    val[k.lower()] = v
                j += 1 + n
        elif typ == 1 and ln == 4:
            val = socket.inet_ntoa(rd)
        else:
            val = None
        out.append({"name": name, "type": typ, "data": val})
        i += ln
    return out


def mdns_evidence(ip: str, records: list[dict]) -> dict | None:
    services = set()
    txt: dict = {}
    inst = None
    for r in records:
        svc = next((s for s in MDNS_SERVICES if r["name"].lower().endswith(s.lower())), None)
        if r["type"] == 12 and svc:
            services.add(svc.split(".")[0])
            inst = inst or r["data"]
        if r["type"] == 16 and isinstance(r["data"], dict) and svc:
            services.add(svc.split(".")[0])
            for k, v in r["data"].items():
                txt.setdefault(k, v)
            inst = inst or r["name"]
    if not services:
        return None
    model = txt.get("ty") or (txt.get("product") or "").strip("()") or txt.get("usb_mdl")
    vendor = pid.canon_vendor(f"{txt.get('usb_mfg', '')} {model or ''}")
    name = inst.split("._")[0] if inst else None
    printing = bool(services & MDNS_PRINT)
    return {"source": "mdns", "ip": ip, "printer": 65 if printing else 30, "vendor": vendor, "model": model,
            "name": name, "uuid": txt.get("uuid"), "location": txt.get("note") or None,
            "detail": f"Bonjour: {', '.join(sorted(services))}" + (f", {model}" if model else "")}


async def probe_mdns(ip: str) -> dict | None:
    replies = await _udp_ask(ip, 5353, dns_query(MDNS_SERVICES), 1.5)
    recs = [r for d in replies for r in dns_parse(d)]
    return mdns_evidence(ip, recs)


async def browse(wait: float = 3.0) -> dict[str, dict]:
    """Multicast DNS-SD browse of the server's own subnet: {ip: evidence}. Printers on other subnets are only
    reached by the unicast query in probe_mdns()."""
    loop = asyncio.get_running_loop()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.bind(("", 0))
        sock.setblocking(False)
        tr, proto = await loop.create_datagram_endpoint(_Udp, sock=sock)
    except Exception:
        return {}
    try:
        tr.sendto(dns_query(MDNS_SERVICES, unicast=True), ("224.0.0.251", 5353))
        await asyncio.sleep(wait)
    finally:
        tr.close()
    by_ip: dict[str, list] = {}
    for data, addr in proto.got:
        by_ip.setdefault(addr[0], []).extend(dns_parse(data))
    out = {}
    for ip, recs in by_ip.items():
        e = mdns_evidence(ip, recs)
        if e:
            out[ip] = e
    return out


# ------------------------------------------------------------------ one address, every probe
async def probe(ip: str, prior: list[dict] | None = None, quick: bool = False, sources: set[str] | None = None) -> list[dict]:
    """Run the probes on one address. prior = evidence already in hand (SNMP, OUI), used to skip PJL on label printers.
    quick = only IPP (a routine status refresh of a printer SNMP doesn't reach)."""
    on = (lambda s: sources is None or s in sources)    # noqa: E731
    ev: list[dict] = []
    ports = await open_ports(ip, (631,) if quick else PORTS)
    if not quick:
        ev.append(ports_evidence(ip, ports))
    jobs = []
    if 631 in ports and on("ipp"):
        jobs.append(probe_ipp(ip))
    if not quick:
        if 80 in ports and on("http"):
            jobs.append(probe_http(ip, False))
        if 443 in ports and on("https"):
            jobs.append(probe_http(ip, True))
        for p, s in ((22, "ssh"), (23, "telnet"), (21, "ftp"), (25, "smtp")):
            if p in ports and on(s):
                jobs.append(probe_banner(ip, p))
        if on("mdns"):
            jobs.append(probe_mdns(ip))
        if on("ssdp"):
            jobs.append(probe_ssdp(ip))
    for r in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(r, dict):
            ev.append(r)
        elif isinstance(r, Exception):
            log.debug("probe %s: %s", ip, r)
    if not quick and 9100 in ports and on("pjl"):
        # any hint of a label printer (its MAC, a web page) and it gets nothing on 9100: it may print what it's sent
        if not any(e and e.get("vendor") in NO_PJL for e in (prior or []) + ev):
            try:
                r = await probe_pjl(ip)
                if r:
                    ev.append(r)
            except Exception as exc:
                log.debug("pjl %s: %s", ip, exc)
    return [e for e in ev if e]


# ------------------------------------------------------------------ the server's own ARP cache
def local_arp() -> dict[str, str]:
    """IP -> MAC from this server's neighbour table (only addresses on its own subnets)."""
    import subprocess
    import sys
    out: dict[str, str] = {}
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/net/arp") as f:
                for line in f.read().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and (mac := pid.norm_mac(parts[3])):
                        out[parts[0]] = mac
        else:
            txt = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", txt):
                if mac := pid.norm_mac(m.group(2)):
                    out[m.group(1)] = mac
    except Exception as exc:
        log.debug("local arp: %s", exc)
    return out


# ------------------------------------------------------------------ WMI on Windows print servers
WMI_SCRIPT = r'''
$ErrorActionPreference = 'SilentlyContinue'
$ports = @{}
Get-CimInstance Win32_TCPIPPrinterPort | ForEach-Object { $ports[$_.Name] = $_.HostAddress }
$out = @(Get-CimInstance Win32_Printer | Where-Object { -not $_.Local -or $ports.ContainsKey($_.PortName) -or $_.PortName -match '^(IP_|\d+\.\d+\.\d+\.\d+)' } | ForEach-Object {
  $h = $ports[$_.PortName]; if (-not $h -and $_.PortName -match '^(?:IP_)?(\d+\.\d+\.\d+\.\d+)') { $h = $Matches[1] }
  @{ name = $_.Name; share = $_.ShareName; shared = [bool]$_.Shared; driver = $_.DriverName; port = $_.PortName; host = $h;
     location = $_.Location; comment = $_.Comment; status = [int]$_.PrinterStatus; server = $env:COMPUTERNAME } })
ConvertTo-Json @($out) -Compress -Depth 2
'''


def wmi_queues(servers: list[str], cfg: dict) -> tuple[list[dict], list[str]]:
    """Print queues on these Windows print servers with the printer address each prints to. Returns (rows, errors)."""
    from .collectors import winrm
    rows, errs = [], []
    for srv in servers:
        try:
            got = winrm.run_ps(srv, cfg, WMI_SCRIPT)
            got = got if isinstance(got, list) else [got] if got else []
            for g in got:
                host = (g.get("host") or "").strip()
                if not host:
                    continue
                try:
                    ip = host if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) else socket.gethostbyname(host)
                except OSError:
                    continue
                rows.append({**g, "ip": ip, "server": g.get("server") or srv})
        except Exception as exc:
            errs.append(f"{srv}: {winrm.classify_error(exc)} ({str(exc)[:120]})")
    return rows, errs


def wmi_evidence(rows: list[dict]) -> dict[str, dict]:
    """{ip: evidence} from print queues: the driver names the model; queue name, share and location are kept."""
    by_ip: dict[str, list[dict]] = {}
    for r in rows:
        by_ip.setdefault(r["ip"], []).append(r)
    out = {}
    for ip, qs in by_ip.items():
        drv = next((q["driver"] for q in qs if q.get("driver") and "universal" not in q["driver"].lower()), None) \
            or next((q["driver"] for q in qs if q.get("driver")), None)
        queues = [f"\\\\{q['server']}\\{q.get('share') or q['name']}" for q in qs]
        out[ip] = {"source": "wmi", "ip": ip, "printer": 55, "vendor": pid.canon_vendor(drv), "model": drv,
                   "name": qs[0].get("share") or qs[0].get("name"), "location": next((q["location"] for q in qs if q.get("location")), None),
                   "queues": queues, "detail": f"print queue {', '.join(queues[:3])}" + (f" (driver {drv})" if drv else "")}
    return out
