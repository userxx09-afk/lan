"""A device's web console on its details page (0.53): finding it (redirects, meta refresh, frames), reading status /
model / supplies from it, whether it may be framed, and that only addresses seen on the network are asked.
Run: python tests/test_web_console.py (DATABASE_URL set, demo loaded)."""
import asyncio, logging, sys, threading
from pathlib import Path
logging.disable(logging.CRITICAL)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
import netinv.main as m
from netinv import printerprobe as pp, webconsole as wc
from netinv.db import ArpEntry, SessionLocal, utcnow

# ------------------------------------------------------------------ parsing
assert wc.frame_ok("HTTP/1.1 200 OK\r\nServer: x") and not wc.frame_ok("HTTP/1.1 200 OK\r\nX-Frame-Options: SAMEORIGIN")
assert not wc.frame_ok("HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'self'")
assert wc.frame_ok("HTTP/1.1 200 OK\r\nContent-Security-Policy: frame-ancestors *")
assert wc.visible_text("<p>Ready<br>to go</p><script>x=1</script>") == "Ready\nto go"
d = wc.details([("HTTP/1.1 200 OK\r\nServer: KS_HTTP/1.0", "<title>Remote UI</title><p>Printer status</p><p>Ready to print</p>"
                 "<p>Black toner 12%</p><p>Cyan 80 %</p><p>Serial Number: XKJ12345</p><input type=password>")])
assert d["status"] == ["Ready to print"] and d["supplies"] == [{"name": "Black", "pct": 12}, {"name": "Cyan", "pct": 80}], d
assert d["serial"] == "XKJ12345" and d["login"] and d["title"] == "Remote UI" and "remote ui" in d["printer_words"], d
d = wc.details([("HTTP/1.0 200 OK", "<title>HP Color LaserJet MFP M479fdw</title><div>Toner low</div><div>Paper jam in Tray 2</div>")])
assert d["vendor"] == "HP" and d["model"] == "HP Color LaserJet MFP M479fdw" and d["status"][:2] == ["Toner low", "Paper jam in Tray 2"], d

# ------------------------------------------------------------------ a fake Canon Remote UI
STATE = {"xfo": False}
PAGES = {
    "/": (302, "", {"Location": "/index.html"}),
    "/index.html": (200, '<html><head><title>Remote UI</title></head><frameset><frame src="menu.html"><frame src="/status.html"></frameset></html>', {}),
    "/menu.html": (200, "<p>Details</p><p>When a password is set, you will be requested to enter your password.</p><button>Log In</button>", {}),
    "/status.html": (200, "<h1>Printer status</h1><p>Ready to print</p><p>Estimated ink levels</p><p>Color 60%</p><p>Black 8%</p>"
                          "<p>Canon PIXMA G7020 series</p>", {}),
}


async def http_h(r, w):
    req = (await r.readuntil(b"\r\n\r\n")).decode()
    path = req.split(" ")[1]
    code, body, hdr = PAGES.get(path, (404, "not found", {}))
    if STATE["xfo"]:
        hdr = {**hdr, "X-Frame-Options": "DENY"}
    head = f"HTTP/1.1 {code} {'OK' if code == 200 else 'Found'}\r\nServer: CANON HTTP Server\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr.items())
    w.write((head + "Connection: close\r\n\r\n" + body).encode())
    await w.drain()
    w.close()

loop = asyncio.new_event_loop()
srv = loop.run_until_complete(asyncio.start_server(http_h, "127.0.0.1", 0))
threading.Thread(target=loop.run_forever, daemon=True).start()
pp.REMAP.update({80: srv.sockets[0].getsockname()[1], 443: 1})

r = wc.inspect("127.0.0.1", fresh=True)
assert r["found"] and r["url"] == "http://127.0.0.1/index.html" and r["embed"] and r["scheme"] == "http", r
assert r["status"][0] == "Ready to print" and {"name": "Black", "pct": 8} in r["supplies"] and r["login"], r
assert r["vendor"] == "Canon" and r["title"] == "Remote UI" and r["model"] == "PIXMA G7020", r
assert wc.details([("HTTP/1.0 200 OK", "<b>Estimated ink levels</b> Color 60%")])["supplies"] == [{"name": "Color", "pct": 60}]
STATE["xfo"] = True
assert wc.inspect("127.0.0.1")["embed"] is True                      # cached for a few minutes
assert wc.inspect("127.0.0.1", fresh=True)["embed"] is False
STATE["xfo"] = False
pp.REMAP.update({80: 1})
assert not wc.inspect("127.0.0.1", fresh=True)["found"]
pp.REMAP.update({80: srv.sockets[0].getsockname()[1]})

# ------------------------------------------------------------------ API: only addresses seen on the network
with TestClient(m.app) as c:
    with SessionLocal() as db:
        db.query(ArpEntry).filter(ArpEntry.ip == "127.0.0.1").delete()
        db.add(ArpEntry(ip="127.0.0.1", mac="50:03:cf:06:e2:33", source="test", last_seen=utcnow()))
        db.commit()
    j = c.get("/api/webconsole?ip=127.0.0.1&fresh=1").json()
    assert j["found"] and j["embed"] and j["status"][0] == "Ready to print", j
    assert c.get("/api/webconsole?ip=10.250.250.250").status_code == 404
    assert c.get("/api/webconsole?ip=example.com").status_code == 404
    assert c.get("/api/webconsole?ip=169.254.169.254").status_code == 404
print("web console OK")
