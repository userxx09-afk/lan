"""A device's own web console (printer Remote UI / Embedded Web Server, switch, UPS, camera...): find it, read what it
shows, and say whether the browser may show it inside NetInventory.

inspect(ip) asks http://ip/ and https://ip/ (self-signed certificates are fine: they are the norm on devices),
follows redirects, meta refreshes and frames on the same device (Canon's Remote UI, HP's EWS and Sharp's pages are
framesets or redirect to /index.html, /hp/device/..., /main.html), and returns:
  url       the page to open (what the browser should load)
  embed     whether the device lets another site show it in a frame (no X-Frame-Options DENY/SAMEORIGIN, no CSP
            frame-ancestors): when it doesn't, the details page offers a link instead
  title, server, login (it asks for a password), and details read from the page text: maker, model, status
  ("Ready to print", "Toner low", "Paper jam"...), supply levels given as a %, serial number, and a short text
  summary.
Only addresses NetInventory has seen (a network device, a MAC sighting, an ARP or DHCP entry) are asked, so this
can't be used to reach arbitrary hosts. Results are kept CACHE_S seconds.
"""
from __future__ import annotations

import asyncio
import html
import ipaddress
import re
import time
from urllib.parse import urljoin, urlparse

from . import printerid as pid
from . import printerprobe as probe

CACHE_S = 300
MAX_PAGES = 6
_cache: dict[str, tuple[float, dict]] = {}

STATUS_RX = re.compile(
    r"\b(ready to print|ready|sleep(?:ing)?(?: mode)?|energy sav(?:er|ing)(?: mode)?|power ?sav(?:e|ing)(?: mode)?|"
    r"warming up|printing|processing|idle|online|offline|paper jam(?: in [\w ]{1,20})?|jam in [\w ]{1,20}|out of paper|no paper|"
    r"load paper|paper (?:empty|out|low)|(?:toner|ink|cartridge|drum)[\w ]{0,12}(?:low|empty|out|end|replace)|"
    r"replace (?:the )?(?:toner|ink|cartridge|drum)[\w ]{0,15}|cover (?:is )?open|door (?:is )?open|"
    r"service call|call for service|error[\w ]{0,20}|waste toner[\w ]{0,15}full)\b", re.I)
SUPPLY_RX = re.compile(r"\b(black|cyan|magenta|yellow|colou?r|toner|ink|drum|waste[\w ]{0,10})\b[^%\n]{0,40}?(\d{1,3})\s?%",
                       re.I)
SERIAL_RX = re.compile(r"\bserial(?: number| no\.?)?\s*[:#]?\s*([A-Z0-9][A-Z0-9-]{4,30})\b", re.I)


def allowed(db, ip: str) -> bool:
    """A real IP address that NetInventory has seen on the network."""
    from sqlalchemy import text
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    for sql in ("SELECT 1 FROM network_devices WHERE ip = :ip", "SELECT 1 FROM mac_devices WHERE ip = :ip",
                "SELECT 1 FROM arp_entries WHERE ip = :ip", "SELECT 1 FROM ip_sightings WHERE ip = :ip",
                "SELECT 1 FROM device_nics WHERE ip = :ip"):
        try:
            if db.execute(text(sql + " LIMIT 1"), {"ip": ip}).first():
                return True
        except Exception:
            db.rollback()
    return False


def visible_text(body: str) -> str:
    b = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", body)
    b = re.sub(r"(?i)<br\s*/?>|</(p|div|tr|li|h\d|td|th|dt|dd|title)>", "\n", b)
    b = re.sub(r"<[^>]+>", " ", b)
    b = html.unescape(b)
    lines = [re.sub(r"[ \t\r\f\v]+", " ", x).strip() for x in b.split("\n")]
    return "\n".join(x for x in lines if x)


def frame_ok(head: str) -> bool:
    xfo = re.search(r"^x-frame-options:\s*(.+)$", head, re.I | re.M)
    if xfo and re.search(r"deny|sameorigin|allow-from", xfo.group(1), re.I):
        return False
    csp = re.search(r"^content-security-policy:\s*(.+)$", head, re.I | re.M)
    if csp:
        m = re.search(r"frame-ancestors([^;]*)", csp.group(1), re.I)
        if m and "*" not in m.group(1):
            return False
    return True


def details(pages: list[tuple[str, str]]) -> dict:
    """What the console pages say: (head, body) pairs, the first being the landing page."""
    texts = [visible_text(b) for _, b in pages]
    allt = "\n".join(texts)
    titles = [probe.page_info(h, b)["title"] for h, b in pages]
    server = probe.page_info(*pages[0])["server"] if pages else ""
    model = next((m for m in (pid.model_in_text(t) for t in titles + [server]) if m), None) or pid.model_in_text(allt[:20000])
    vendor = pid.canon_vendor(" ".join(titles) + " " + server) or pid.canon_vendor(allt[:5000])
    status, seen = [], set()
    for m in STATUS_RX.finditer(allt):
        s = re.sub(r"\s+", " ", m.group(0)).strip()
        k = s.lower()
        if k not in seen and not (k == "ready" and "ready to print" in seen):
            seen.add(k)
            status.append(s[:1].upper() + s[1:])
        if len(status) >= 6:
            break
    supplies, sk = [], set()
    for m in SUPPLY_RX.finditer(allt):
        # the supply named nearest the number ("Estimated ink levels Color 60%" is Color, not Ink)
        # ("Black toner 12%" is Black): a colour named nearest the number, else the nearest supply word
        names = re.findall(r"black|cyan|magenta|yellow|colou?r", m.group(0), re.I) or \
            re.findall(r"toner|ink|drum|waste", m.group(0), re.I)
        name, pct = (names[-1] if names else m.group(1)).strip().title(), int(m.group(2))
        if pct <= 100 and name not in sk:
            sk.add(name)
            supplies.append({"name": name, "pct": pct})
    serial = SERIAL_RX.search(allt)
    login = any(re.search(r"<input[^>]+type=[\"']?password", b, re.I) for _, b in pages) or \
        bool(re.search(r"\b(log ?in|sign ?in|password)\b", allt[:3000], re.I))
    summary = "\n".join(x for x in texts[0].split("\n") if len(x) > 1)[:1200] if texts else ""
    return {"title": next((t for t in titles if t), ""), "server": server, "vendor": vendor, "model": model,
            "status": status, "supplies": supplies[:8], "serial": serial.group(1) if serial else None, "login": login,
            "summary": summary, "printer_words": pid.printer_words(" ".join(titles) + " " + allt[:20000])[:6]}


async def _site(ip: str, tls: bool) -> dict | None:
    port = 443 if tls else 80
    scheme = "https" if tls else "http"
    try:
        head, body, loc = await probe._get(ip, port, tls)
    except Exception:
        return None
    if not head.startswith("HTTP/"):
        return None
    path, pages, hops = "/", [], 0
    while loc and hops < 3:                              # redirects / meta refresh to the real start page
        u = urlparse(urljoin(f"{scheme}://{ip}{path}", loc))
        if u.hostname not in (ip, None):
            break
        if u.scheme != scheme:                           # http -> https: the https pass reads it
            return {"redirect_scheme": u.scheme}
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        try:
            h2, b2, loc = await probe._get(ip, port, tls, path)
        except Exception:
            break
        head, body = h2, b2
        hops += 1
    pages.append((head, body))
    # frames and iframes on the same device (Canon Remote UI, older HP / Sharp / Ricoh pages)
    for src in re.findall(r"<i?frame[^>]+src=[\"']?([^\"'>\s]+)", body, re.I)[:MAX_PAGES - 1]:
        u = urlparse(urljoin(f"{scheme}://{ip}{path}", src))
        if u.hostname not in (ip, None) or u.scheme not in ("http", "https"):
            continue
        try:
            h3, b3, _ = await probe._get(ip, port, tls, (u.path or "/") + (f"?{u.query}" if u.query else ""))
            pages.append((h3, b3))
        except Exception:
            pass
    code = head.split("\r\n", 1)[0].split(" ")[1] if " " in head.split("\r\n", 1)[0] else ""
    return {"url": f"{scheme}://{ip}{path}", "scheme": scheme, "code": code, "embed": frame_ok(head), "pages": pages}


async def _inspect(ip: str) -> dict:
    plain, secure = await asyncio.gather(_site(ip, False), _site(ip, True))
    sites = [s for s in (plain, secure) if s and s.get("pages")]
    if not sites:
        return {"ip": ip, "found": False, "message": "No web console: nothing answers on port 80 (HTTP) or 443 (HTTPS)."}
    # prefer the one that isn't an error page, then plain HTTP (no certificate warning when embedded)
    site = sorted(sites, key=lambda s: (not s["code"].startswith("2"), s["scheme"] == "https"))[0]
    d = details(site["pages"])
    return {"ip": ip, "found": True, "url": site["url"], "scheme": site["scheme"], "embed": site["embed"],
            "both": len(sites) == 2, "other_url": next((s["url"] for s in sites if s is not site), None),
            "code": site["code"], **d, "checked": time.time()}


def inspect(ip: str, fresh: bool = False) -> dict:
    hit = _cache.get(ip)
    if hit and not fresh and time.time() - hit[0] < CACHE_S:
        return hit[1]
    r = asyncio.run(_inspect(ip))
    _cache[ip] = (time.time(), r)
    return r
